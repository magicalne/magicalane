use std::{
    future::Future,
    io::{Error, ErrorKind::ConnectionAborted, Result},
    pin::Pin,
    sync::{
        Mutex as StdMutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll, ready},
    time::{Duration, Instant as StdInstant},
};

use bytes::{Buf, BytesMut};
use log::{error, info, trace};
use pin_project_lite::pin_project;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    time::{Instant as TokioInstant, Sleep},
};
use tokio_util::io::{poll_read_buf, poll_write_buf};

/// Default idle grace on the remaining direction after one side sends EOF.
pub const DEFAULT_HALF_CLOSE_TIMEOUT: Duration = Duration::from_secs(60);

const INITIAL_BUF_CAP: usize = 8 * 1024;
const BULK_PROMOTE_BYTES: usize = 16 * 1024;
const POOL_MIN_CAP: usize = 32 * 1024;
const POOL_MAX_BUFS: usize = 128;

const LOG_WINDOW: Duration = Duration::from_secs(10);
const LOG_BURST_PER_WINDOW: u32 = 4;

#[repr(align(64))]
struct AlignedCounter(AtomicU64);

impl AlignedCounter {
    const fn new(v: u64) -> Self {
        Self(AtomicU64::new(v))
    }
    #[inline]
    fn load(&self, ord: Ordering) -> u64 {
        self.0.load(ord)
    }
    #[inline]
    fn store(&self, v: u64, ord: Ordering) {
        self.0.store(v, ord)
    }
    #[inline]
    fn fetch_add(&self, v: u64, ord: Ordering) -> u64 {
        self.0.fetch_add(v, ord)
    }
}

static ACTIVE_RELAYS: AtomicUsize = AtomicUsize::new(0);
static HALF_CLOSE_TEARDOWNS: AlignedCounter = AlignedCounter::new(0);
static TX_BYTES: AlignedCounter = AlignedCounter::new(0);
static RX_BYTES: AlignedCounter = AlignedCounter::new(0);
static LOG_LIMITER: StdMutex<Option<TeardownLogLimiter>> = StdMutex::new(None);
static BUF_POOL: StdMutex<Vec<BytesMut>> = StdMutex::new(Vec::new());

fn take_buf(cap: usize) -> BytesMut {
    if cap >= POOL_MIN_CAP
        && let Ok(mut pool) = BUF_POOL.lock()
        && let Some(mut buf) = pool.pop()
    {
        buf.clear();
        if buf.capacity() < cap {
            buf.reserve(cap);
        }
        return buf;
    }
    BytesMut::with_capacity(cap)
}

fn return_buf(mut buf: BytesMut) {
    if buf.capacity() < POOL_MIN_CAP || buf.capacity() > 256 * 1024 {
        return;
    }
    buf.clear();
    if let Ok(mut pool) = BUF_POOL.lock()
        && pool.len() < POOL_MAX_BUFS
    {
        pool.push(buf);
    }
}

/// Relay origin tag emitted in forced half-close teardown logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayRole {
    Relay,
    Server,
    Tproxy,
    Socks5,
    HttpIn,
    Tun,
    Tsnet,
}

impl RelayRole {
    pub fn from_label(label: &'static str) -> Self {
        match label {
            "server" => Self::Server,
            "tproxy" => Self::Tproxy,
            "socks5" => Self::Socks5,
            "httpin" => Self::HttpIn,
            "tun" => Self::Tun,
            "tsnet" => Self::Tsnet,
            _ => Self::Relay,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Relay => "relay",
            Self::Server => "server",
            Self::Tproxy => "tproxy",
            Self::Socks5 => "socks5",
            Self::HttpIn => "httpin",
            Self::Tun => "tun",
            Self::Tsnet => "tsnet",
        }
    }
}

/// Number of `Proxy` instances currently alive in this process.
pub fn active_relays() -> usize {
    ACTIVE_RELAYS.load(Ordering::Relaxed)
}

/// Cumulative `(tx_bytes, rx_bytes)` forwarded across all `Proxy` relays.
pub fn traffic_counters() -> (u64, u64) {
    (
        TX_BYTES.load(Ordering::Relaxed),
        RX_BYTES.load(Ordering::Relaxed),
    )
}

/// Reset cumulative `(tx_bytes, rx_bytes)` counters (e.g. on VPN session start).
pub fn reset_traffic_counters() {
    TX_BYTES.store(0, Ordering::Relaxed);
    RX_BYTES.store(0, Ordering::Relaxed);
}

/// Cumulative count of half-closed relays torn down after their remaining
/// direction stayed idle past `half_close_timeout`.
pub fn half_close_teardowns() -> u64 {
    HALF_CLOSE_TEARDOWNS.load(Ordering::Relaxed)
}

struct ActiveRelayGuard;

impl ActiveRelayGuard {
    fn new() -> Self {
        ACTIVE_RELAYS.fetch_add(1, Ordering::Relaxed);
        Self
    }
}

impl Drop for ActiveRelayGuard {
    fn drop(&mut self) {
        ACTIVE_RELAYS.fetch_sub(1, Ordering::Relaxed);
    }
}

struct CounterBatch<const IS_TX: bool>(u64);

impl<const IS_TX: bool> Drop for CounterBatch<IS_TX> {
    #[inline]
    fn drop(&mut self) {
        if self.0 > 0 {
            if IS_TX {
                TX_BYTES.fetch_add(self.0, Ordering::Relaxed);
            } else {
                RX_BYTES.fetch_add(self.0, Ordering::Relaxed);
            }
        }
    }
}

struct TeardownLogLimiter {
    window_start: StdInstant,
    emitted_in_window: u32,
    suppressed: u64,
}

impl TeardownLogLimiter {
    fn new(now: StdInstant) -> Self {
        Self {
            window_start: now,
            emitted_in_window: 0,
            suppressed: 0,
        }
    }

    fn allow(&mut self, now: StdInstant) -> Option<u64> {
        if now.saturating_duration_since(self.window_start) >= LOG_WINDOW {
            self.window_start = now;
            self.emitted_in_window = 0;
        }
        if self.emitted_in_window < LOG_BURST_PER_WINDOW {
            self.emitted_in_window += 1;
            let s = self.suppressed;
            self.suppressed = 0;
            Some(s)
        } else {
            self.suppressed += 1;
            None
        }
    }
}

fn describe_half_close(
    role: RelayRole,
    i_eof: bool,
    o_eof: bool,
    i_done: bool,
) -> (&'static str, &'static str) {
    match (i_eof, o_eof) {
        (false, true) => {
            let state = match role {
                RelayRole::Server => "close-wait",
                RelayRole::Tproxy | RelayRole::Socks5 | RelayRole::HttpIn => "fin-wait-2",
                _ => "dst-eof",
            };
            (state, "src->dst")
        }
        (true, false) => {
            let state = match role {
                RelayRole::Server => "fin-wait-2",
                RelayRole::Tproxy | RelayRole::Socks5 | RelayRole::HttpIn => "close-wait",
                _ => "src-eof",
            };
            (state, "dst->src")
        }
        _ => {
            let dir = if !i_done { "dst->src" } else { "src->dst" };
            ("shutdown-pending", dir)
        }
    }
}

fn record_half_close_teardown(
    role: RelayRole,
    i_eof: bool,
    o_eof: bool,
    i_done: bool,
    age: Duration,
    grace: Duration,
) {
    let total = HALF_CLOSE_TEARDOWNS.fetch_add(1, Ordering::Relaxed) + 1;
    let allowed = {
        let now = StdInstant::now();
        let mut guard = LOG_LIMITER.lock().unwrap();
        let lim = guard.get_or_insert_with(|| TeardownLogLimiter::new(now));
        lim.allow(now)
    };
    if let Some(suppressed) = allowed {
        let (state, remaining) = describe_half_close(role, i_eof, o_eof, i_done);
        let label = role.as_str();
        info!(
            "relay[{label}]: forced half-close teardown state={state} remaining={remaining} age={:.1}s idle_limit={:.1}s total={total} suppressed={suppressed}",
            age.as_secs_f64(),
            grace.as_secs_f64(),
        );
    }
}

pin_project! {
    /// Bidirectional stream relay with lazy/pooled buffers, compile-time
    /// direction specialization, inline half-close timer, and batched counters.
    pub struct Proxy<I, O> {
        i: Reader<I, true>,
        o: Reader<O, false>,
        half_close_timeout: Option<Duration>,
        half_closed_since: Option<TokioInstant>,
        #[pin]
        idle_deadline: Option<Sleep>,
        role: RelayRole,
        _guard: ActiveRelayGuard,
    }
}

impl<I, O> Proxy<I, O>
where
    I: AsyncRead + AsyncWrite + Unpin,
    O: AsyncRead + AsyncWrite + Unpin,
{
    pub fn new(i: I, o: O, capacity: usize) -> Self {
        Self {
            i: Reader::new(i, capacity),
            o: Reader::new(o, capacity),
            half_close_timeout: Some(DEFAULT_HALF_CLOSE_TIMEOUT),
            half_closed_since: None,
            idle_deadline: None,
            role: RelayRole::Relay,
            _guard: ActiveRelayGuard::new(),
        }
    }

    pub fn with_half_close_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.half_close_timeout = timeout;
        self
    }

    pub fn with_role(mut self, role: RelayRole) -> Self {
        self.role = role;
        self
    }

    pub fn with_label(mut self, label: &'static str) -> Self {
        self.role = RelayRole::from_label(label);
        self
    }
}

impl<I, O> Future for Proxy<I, O>
where
    I: AsyncRead + AsyncWrite + Unpin,
    O: AsyncRead + AsyncWrite + Unpin,
{
    type Output = Result<()>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut this = self.project();
        trace!("poll");
        this.i.progressed = false;
        this.o.progressed = false;

        let _ = this.i.poll_copy_into(cx, this.o)?;
        let _ = this.o.poll_copy_into(cx, this.i)?;

        if this.i.is_done() && this.o.is_done() {
            return Poll::Ready(Ok(()));
        }

        if let Some(grace) = *this.half_close_timeout
            && (this.i.read_eof || this.o.read_eof)
        {
            let now = TokioInstant::now();
            let progressed = this.i.progressed || this.o.progressed;
            if this.half_closed_since.is_none() {
                *this.half_closed_since = Some(now);
                this.idle_deadline
                    .set(Some(tokio::time::sleep_until(now + grace)));
            } else if progressed && let Some(sleep) = this.idle_deadline.as_mut().as_pin_mut() {
                sleep.reset(now + grace);
            }
            if let Some(sleep) = this.idle_deadline.as_mut().as_pin_mut()
                && sleep.poll(cx).is_ready()
            {
                let age = this
                    .half_closed_since
                    .map(|t| now.saturating_duration_since(t))
                    .unwrap_or(grace);
                record_half_close_teardown(
                    *this.role,
                    this.i.read_eof,
                    this.o.read_eof,
                    this.i.is_done(),
                    age,
                    grace,
                );
                return Poll::Ready(Ok(()));
            }
        }

        Poll::Pending
    }
}

enum BufRead {
    Read,
    NotEmpty,
    Eof,
}

enum BufWrite {
    BufEmpty,
    Partial,
    All(usize),
}

struct Reader<I, const IS_TX: bool> {
    buf: BytesMut,
    allocated_cap: usize,
    total_read: usize,
    next_capacity: usize,
    max_capacity: usize,
    is_shutdown: bool,
    read_eof: bool,
    progressed: bool,
    io: I,
    flushing: bool,
}

impl<I, const IS_TX: bool> Reader<I, IS_TX> {
    fn release_buf(&mut self) {
        let cap = self.allocated_cap;
        self.allocated_cap = 0;
        let mut buf = std::mem::take(&mut self.buf);
        if cap >= POOL_MIN_CAP {
            buf.clear();
            buf.reserve(cap);
            return_buf(buf);
        }
    }
}

impl<I, const IS_TX: bool> Drop for Reader<I, IS_TX> {
    fn drop(&mut self) {
        self.release_buf();
    }
}

impl<I, const IS_TX: bool> Reader<I, IS_TX>
where
    I: AsyncRead + Unpin,
{
    #[inline]
    fn dir() -> &'static str {
        if IS_TX { "src->dst" } else { "dst->src" }
    }

    fn new(io: I, capacity: usize) -> Self {
        let max_capacity = capacity.max(1);
        let next_capacity = max_capacity.min(INITIAL_BUF_CAP);
        Self {
            buf: BytesMut::new(),
            allocated_cap: 0,
            total_read: 0,
            next_capacity,
            max_capacity,
            is_shutdown: false,
            read_eof: false,
            progressed: false,
            io,
            flushing: false,
        }
    }

    #[inline]
    fn is_done(&self) -> bool {
        self.is_shutdown
    }

    fn poll_copy_into<O: AsyncWrite + Unpin, const DST_TX: bool>(
        &mut self,
        cx: &mut Context<'_>,
        dst: &mut Reader<O, DST_TX>,
    ) -> Poll<Result<()>> {
        if dst.is_shutdown {
            trace!("{} already shutdown", Self::dir());
            return Poll::Ready(Ok(()));
        }

        if self.flushing {
            ready!(self.poll_flush(cx, dst))?;
        }

        if self.read_eof {
            trace!("{} shutting down", Self::dir());
            ready!(Pin::new(&mut dst.io).poll_shutdown(cx))?;
            dst.is_shutdown = true;
            return Poll::Ready(Ok(()));
        }

        let mut needs_flush = false;
        let mut batch = CounterBatch::<IS_TX>(0);

        loop {
            match self.poll_read(cx)? {
                Poll::Pending => {
                    if needs_flush {
                        let _ = self.poll_flush(cx, dst)?;
                    }
                    return Poll::Pending;
                }
                Poll::Ready(BufRead::NotEmpty) | Poll::Ready(BufRead::Read) => {
                    match self.drain_into(cx, dst, &mut batch.0)? {
                        BufWrite::All(sz) => {
                            debug_assert!(sz > 0);
                            needs_flush = true;
                        }
                        BufWrite::Partial => {
                            ready!(self.poll_flush(cx, dst))?;
                            if let BufWrite::Partial = self.drain_into(cx, dst, &mut batch.0)? {
                                return Poll::Pending;
                            }
                            needs_flush = false;
                        }
                        BufWrite::BufEmpty => {
                            error!(
                                "{} invalid state: attempted to write from an empty buffer",
                                Self::dir()
                            );
                            debug_assert!(false, "The write buffer should never be empty");
                            return Poll::Ready(Ok(()));
                        }
                    }
                }
                Poll::Ready(BufRead::Eof) => {
                    self.read_eof = true;
                    trace!("{} shutting down", Self::dir());
                    debug_assert!(!dst.is_shutdown, "attempted to shut down destination twice");
                    ready!(Pin::new(&mut dst.io).poll_shutdown(cx))?;
                    dst.is_shutdown = true;
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }

    fn poll_read(&mut self, cx: &mut Context<'_>) -> Poll<Result<BufRead>> {
        if self.buf.has_remaining() {
            trace!(
                "{} skipping read (remaining={})",
                Self::dir(),
                self.buf.remaining()
            );
            return Poll::Ready(Ok(BufRead::NotEmpty));
        }
        self.buf.clear();
        if self.allocated_cap < self.next_capacity {
            let prev_cap = self.allocated_cap;
            let new_buf = take_buf(self.next_capacity);
            self.allocated_cap = new_buf.capacity();
            let mut old = std::mem::replace(&mut self.buf, new_buf);
            if prev_cap >= POOL_MIN_CAP {
                old.clear();
                old.reserve(prev_cap);
                return_buf(old);
            }
        } else if self.buf.capacity() < self.allocated_cap {
            // O(1) in-place reclaim of the already-allocated backing buffer (len == 0).
            self.buf.reserve(self.allocated_cap);
        }
        debug_assert!(
            self.buf.capacity() > 0,
            "relay buffer must have non-zero capacity"
        );
        trace!("{} reading", Self::dir());
        let sz = ready!(poll_read_buf(Pin::new(&mut self.io), cx, &mut self.buf))?;
        trace!("{} read {}B", Self::dir(), sz);

        if sz > 0 {
            self.progressed = true;
            self.total_read = self.total_read.saturating_add(sz);
            if self.next_capacity < self.max_capacity && self.total_read >= BULK_PROMOTE_BYTES {
                self.next_capacity = self.max_capacity;
            }
            Poll::Ready(Ok(BufRead::Read))
        } else {
            trace!("{} eof", Self::dir());
            self.release_buf();
            Poll::Ready(Ok(BufRead::Eof))
        }
    }

    fn drain_into<O: AsyncWrite + Unpin, const DST_TX: bool>(
        &mut self,
        cx: &mut Context<'_>,
        dst: &mut Reader<O, DST_TX>,
        batch_bytes: &mut u64,
    ) -> Result<BufWrite> {
        let mut sz = 0;

        while self.buf.has_remaining() {
            trace!("{} writing {}B", Self::dir(), self.buf.remaining());
            let n = match poll_write_buf(Pin::new(&mut dst.io), cx, &mut self.buf)? {
                Poll::Pending => {
                    if sz > 0 {
                        self.progressed = true;
                    }
                    return Ok(BufWrite::Partial);
                }
                Poll::Ready(n) => n,
            };
            trace!("{} wrote {}B", Self::dir(), n);
            if n == 0 {
                return Err(Error::new(ConnectionAborted, "Connection closed."));
            }
            *batch_bytes += n as u64;
            sz += n;
        }

        if sz == 0 {
            Ok(BufWrite::BufEmpty)
        } else {
            self.progressed = true;
            Ok(BufWrite::All(sz))
        }
    }

    fn poll_flush<O: AsyncWrite + Unpin, const DST_TX: bool>(
        &mut self,
        cx: &mut Context<'_>,
        dst: &mut Reader<O, DST_TX>,
    ) -> Poll<Result<()>> {
        trace!("{} flushing", Self::dir());
        match Pin::new(&mut dst.io).poll_flush(cx) {
            Poll::Ready(Ok(_)) => {
                trace!("{} flushed", Self::dir());
                self.flushing = false;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => {
                self.flushing = true;
                Poll::Pending
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn origin_half_close_idle_teardown() {
        let (mut client_ext, client_in) = tokio::io::duplex(4096);
        let (mut origin_ext, origin_in) = tokio::io::duplex(4096);

        let before = half_close_teardowns();
        let proxy = Proxy::new(client_in, origin_in, 4096)
            .with_half_close_timeout(Some(Duration::from_millis(100)))
            .with_role(RelayRole::Server);
        let task = tokio::spawn(async move { std::pin::pin!(proxy).await });

        origin_ext.shutdown().await.unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(client_ext.read(&mut buf).await.unwrap(), 0);

        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("relay must tear down after half_close_timeout")
            .unwrap()
            .unwrap();
        assert!(half_close_teardowns() > before);
        assert!(client_ext.write_all(b"late").await.is_err());
    }

    #[tokio::test]
    async fn client_half_close_idle_teardown() {
        let (mut client_ext, client_in) = tokio::io::duplex(4096);
        let (mut origin_ext, origin_in) = tokio::io::duplex(4096);

        let before = half_close_teardowns();
        let proxy = Proxy::new(client_in, origin_in, 4096)
            .with_half_close_timeout(Some(Duration::from_millis(100)))
            .with_role(RelayRole::Server);
        let task = tokio::spawn(async move { std::pin::pin!(proxy).await });

        client_ext.write_all(b"request").await.unwrap();
        client_ext.shutdown().await.unwrap();

        let mut req = [0u8; 7];
        origin_ext.read_exact(&mut req).await.unwrap();
        assert_eq!(&req, b"request");
        let mut eof = [0u8; 1];
        assert_eq!(origin_ext.read(&mut eof).await.unwrap(), 0);

        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("relay must tear down after half_close_timeout")
            .unwrap()
            .unwrap();
        assert!(half_close_teardowns() > before);
        let _keep_origin_alive = origin_ext;
    }

    #[tokio::test]
    async fn half_close_resets_idle_on_activity() {
        let (mut client_ext, client_in) = tokio::io::duplex(4096);
        let (mut origin_ext, origin_in) = tokio::io::duplex(4096);

        let proxy = Proxy::new(client_in, origin_in, 4096)
            .with_half_close_timeout(Some(Duration::from_millis(150)))
            .with_role(RelayRole::Server);
        let task = tokio::spawn(async move { std::pin::pin!(proxy).await });

        client_ext.write_all(b"go").await.unwrap();
        client_ext.shutdown().await.unwrap();

        let mut go = [0u8; 2];
        origin_ext.read_exact(&mut go).await.unwrap();

        let writer = tokio::spawn(async move {
            for i in 0..6u8 {
                tokio::time::sleep(Duration::from_millis(60)).await;
                origin_ext.write_all(&[b'A' + i]).await.unwrap();
            }
            origin_ext.shutdown().await.unwrap();
        });

        let mut got = Vec::new();
        client_ext.read_to_end(&mut got).await.unwrap();
        writer.await.unwrap();
        task.await.unwrap().unwrap();
        assert_eq!(got, b"ABCDEF");
    }

    #[tokio::test]
    async fn healthy_bidirectional_idle_survives_bound() {
        let (mut client_ext, client_in) = tokio::io::duplex(4096);
        let (mut origin_ext, origin_in) = tokio::io::duplex(4096);

        let proxy = Proxy::new(client_in, origin_in, 4096)
            .with_half_close_timeout(Some(Duration::from_millis(80)))
            .with_role(RelayRole::Server);
        let task = tokio::spawn(async move { std::pin::pin!(proxy).await });

        tokio::time::sleep(Duration::from_millis(260)).await;

        client_ext.write_all(b"c2o").await.unwrap();
        let mut b1 = [0u8; 3];
        origin_ext.read_exact(&mut b1).await.unwrap();
        assert_eq!(&b1, b"c2o");

        origin_ext.write_all(b"o2c").await.unwrap();
        let mut b2 = [0u8; 3];
        client_ext.read_exact(&mut b2).await.unwrap();
        assert_eq!(&b2, b"o2c");

        drop(client_ext);
        drop(origin_ext);
        task.await.unwrap().unwrap();
    }

    #[test]
    fn rate_limiter_caps_burst_and_tracks_suppressed() {
        let t0 = StdInstant::now();
        let mut lim = TeardownLogLimiter::new(t0);
        for _ in 0..LOG_BURST_PER_WINDOW {
            assert_eq!(lim.allow(t0), Some(0));
        }
        assert_eq!(lim.allow(t0), None);
        assert_eq!(lim.allow(t0 + Duration::from_secs(1)), None);
        assert_eq!(lim.allow(t0 + LOG_WINDOW), Some(2));
        assert_eq!(lim.allow(t0 + LOG_WINDOW), Some(0));
    }

    #[tokio::test]
    async fn reader_reclaims_buffer_and_pools_on_eof() {
        let (mut client_ext, client_in) = tokio::io::duplex(64 * 1024);
        let (mut origin_ext, origin_in) = tokio::io::duplex(64 * 1024);
        let proxy = Proxy::new(client_in, origin_in, 64 * 1024).with_half_close_timeout(None);
        let task = tokio::spawn(async move { std::pin::pin!(proxy).await });

        let chunk = vec![0xABu8; 4096];
        let mut rx = vec![0u8; 4096];
        for _ in 0..8 {
            client_ext.write_all(&chunk).await.unwrap();
            origin_ext.read_exact(&mut rx).await.unwrap();
        }
        client_ext.shutdown().await.unwrap();
        origin_ext.shutdown().await.unwrap();
        task.await.unwrap().unwrap();

        let pooled = take_buf(64 * 1024);
        assert!(pooled.capacity() >= 64 * 1024);
        return_buf(pooled);

        // Directly verify in-place reclaim preserves the backing allocation pointer.
        let (mut w, r) = tokio::io::duplex(64 * 1024);
        let (dw, mut dr) = tokio::io::duplex(64 * 1024);
        let mut reader: Reader<_, true> = Reader::new(r, 64 * 1024);
        let mut writer: Reader<_, false> = Reader::new(dw, 64 * 1024);
        let mut prev_ptr = None;
        for _ in 0..8 {
            w.write_all(&chunk).await.unwrap();
            std::future::poll_fn(|cx| {
                assert!(matches!(
                    reader.poll_read(cx),
                    Poll::Ready(Ok(BufRead::Read))
                ));
                if reader.allocated_cap >= 64 * 1024 {
                    let cur_ptr = reader.buf.as_ptr();
                    if let Some(p) = prev_ptr {
                        assert_eq!(cur_ptr, p, "backing buffer must be reclaimed in place");
                    }
                    prev_ptr = Some(cur_ptr);
                }
                let mut n = 0;
                let _ = reader.drain_into(cx, &mut writer, &mut n).unwrap();
                Poll::Ready(())
            })
            .await;
            dr.read_exact(&mut rx).await.unwrap();
        }
        assert!(
            reader.allocated_cap >= 64 * 1024,
            "reader must promote to max_capacity after bulk traffic"
        );
        reader.release_buf();
        assert_eq!(reader.allocated_cap, 0);
        let pool_len = BUF_POOL.lock().unwrap().len();
        assert!(
            pool_len > 0,
            "released >= 32 KiB buffer must be returned to BUF_POOL"
        );
    }
}
