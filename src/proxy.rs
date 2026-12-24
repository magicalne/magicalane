use std::{
    io::{Error, ErrorKind::ConnectionAborted, Result},
    pin::Pin,
    sync::{
        Mutex as StdMutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant as StdInstant},
};

use bytes::{Buf, BytesMut};
use futures::{Future, ready};
use log::{error, info, trace};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    time::{Instant as TokioInstant, Sleep},
};
use tokio_util::io::{poll_read_buf, poll_write_buf};

/// Default idle grace on the remaining direction after one side sends EOF.
pub const DEFAULT_HALF_CLOSE_TIMEOUT: Duration = Duration::from_secs(60);

const LOG_WINDOW: Duration = Duration::from_secs(10);
const LOG_BURST_PER_WINDOW: u32 = 4;

static ACTIVE_RELAYS: AtomicUsize = AtomicUsize::new(0);
static HALF_CLOSE_TEARDOWNS: AtomicU64 = AtomicU64::new(0);
static TX_BYTES: AtomicU64 = AtomicU64::new(0);
static RX_BYTES: AtomicU64 = AtomicU64::new(0);
static LOG_LIMITER: StdMutex<Option<TeardownLogLimiter>> = StdMutex::new(None);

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

    /// Returns `Some(suppressed_count)` if this event should be logged now,
    /// or `None` when suppressed by the burst cap.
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
    label: &str,
    i_eof: bool,
    o_eof: bool,
    i_done: bool,
) -> (&'static str, &'static str) {
    match (i_eof, o_eof) {
        // dst (`o`) sent EOF first; `src->dst` (`i -> o`) stalled.
        // On server (`o` = origin TCP), `o` received FIN -> CLOSE-WAIT.
        // On client inbound (`i` = local client TCP), `i` had SHUT_WR -> FIN-WAIT-2.
        (false, true) => {
            let state = match label {
                "server" => "close-wait",
                "tproxy" | "socks5" | "httpin" => "fin-wait-2",
                _ => "dst-eof",
            };
            (state, "src->dst")
        }
        // src (`i`) sent EOF first; `dst->src` (`o -> i`) stalled.
        // On server (`o` = origin TCP), `o` had SHUT_WR -> FIN-WAIT-2.
        // On client inbound (`i` = local client TCP), `i` received FIN -> CLOSE-WAIT.
        (true, false) => {
            let state = match label {
                "server" => "fin-wait-2",
                "tproxy" | "socks5" | "httpin" => "close-wait",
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
    label: &'static str,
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
        let (state, remaining) = describe_half_close(label, i_eof, o_eof, i_done);
        info!(
            "relay[{label}]: forced half-close teardown state={state} remaining={remaining} age={:.1}s idle_limit={:.1}s total={total} suppressed={suppressed}",
            age.as_secs_f64(),
            grace.as_secs_f64(),
        );
    }
}

/// Bidirectional stream relay (originally derived from linkerd2-proxy)
/// with an idle-based grace bound on the remaining open direction once
/// either peer has sent EOF (issue #31).
#[pin_project::pin_project]
pub struct Proxy<I, O> {
    i: Reader<I>,
    o: Reader<O>,
    half_close_timeout: Option<Duration>,
    half_closed_since: Option<TokioInstant>,
    idle_deadline: Option<Pin<Box<Sleep>>>,
    label: &'static str,
    _guard: ActiveRelayGuard,
}

impl<I, O> Proxy<I, O>
where
    I: AsyncRead + AsyncWrite + Unpin,
    O: AsyncRead + AsyncWrite + Unpin,
{
    pub fn new(i: I, o: O, capacity: usize) -> Self {
        Self {
            i: Reader::new(i, "src->dst", capacity),
            o: Reader::new(o, "dst->src", capacity),
            half_close_timeout: Some(DEFAULT_HALF_CLOSE_TIMEOUT),
            half_closed_since: None,
            idle_deadline: None,
            label: "relay",
            _guard: ActiveRelayGuard::new(),
        }
    }

    /// Set the idle grace applied to the remaining open direction after
    /// one side reaches EOF (`None` disables the half-close bound).
    pub fn with_half_close_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.half_close_timeout = timeout;
        self
    }

    /// Tag emitted in forced-teardown log lines (`"server"`, `"tproxy"`,
    /// `"socks5"`, `"httpin"`, `"tun"`).
    pub fn with_label(mut self, label: &'static str) -> Self {
        self.label = label;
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
        let this = self.project();
        trace!("poll");
        this.i.progressed = false;
        this.o.progressed = false;

        let _ = this.i.poll_copy_into(cx, this.o)?;
        let _ = this.o.poll_copy_into(cx, this.i)?;

        if this.i.is_done() && this.o.is_done() {
            return Poll::Ready(Ok(()));
        }

        // Half-close idle bound: armed ONLY once at least one side has
        // reached EOF. Healthy full-duplex relays (!i.read_eof && !o.read_eof)
        // never arm this timer, so arbitrary silent waits with both halves
        // open are unaffected.
        if let Some(grace) = *this.half_close_timeout {
            if this.i.read_eof || this.o.read_eof {
                let now = TokioInstant::now();
                let progressed = this.i.progressed || this.o.progressed;
                if this.half_closed_since.is_none() {
                    *this.half_closed_since = Some(now);
                    *this.idle_deadline = Some(Box::pin(tokio::time::sleep_until(now + grace)));
                } else if progressed {
                    if let Some(sleep) = this.idle_deadline.as_mut() {
                        sleep.as_mut().reset(now + grace);
                    }
                }
                if let Some(sleep) = this.idle_deadline.as_mut() {
                    if sleep.as_mut().poll(cx).is_ready() {
                        let age = this
                            .half_closed_since
                            .map(|t| now.saturating_duration_since(t))
                            .unwrap_or(grace);
                        record_half_close_teardown(
                            this.label,
                            this.i.read_eof,
                            this.o.read_eof,
                            this.i.is_done(),
                            age,
                            grace,
                        );
                        return Poll::Ready(Ok(()));
                    }
                }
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

struct Reader<I> {
    buf: BytesMut,
    is_shutdown: bool,
    read_eof: bool,
    progressed: bool,
    io: I,
    direction: &'static str,
    flushing: bool,
}

impl<I> Reader<I>
where
    I: AsyncRead + Unpin,
{
    fn new(io: I, direction: &'static str, capacity: usize) -> Self {
        Self {
            buf: BytesMut::with_capacity(capacity),
            is_shutdown: false,
            read_eof: false,
            progressed: false,
            io,
            direction,
            flushing: false,
        }
    }

    fn is_done(&self) -> bool {
        self.is_shutdown
    }

    /// Reads data from `self` and writes it to `dst`.
    /// Returns ready when the destination write half has shut down.
    fn poll_copy_into<O: AsyncWrite + Unpin>(
        &mut self,
        cx: &mut Context<'_>,
        dst: &mut Reader<O>,
    ) -> Poll<Result<()>> {
        if dst.is_shutdown {
            trace!("{} already shutdown", self.direction);
            return Poll::Ready(Ok(()));
        }

        if self.flushing {
            ready!(self.poll_flush(cx, dst))?;
        }

        if self.read_eof {
            trace!("{} shutting down", self.direction);
            ready!(Pin::new(&mut dst.io).poll_shutdown(cx))?;
            dst.is_shutdown = true;
            return Poll::Ready(Ok(()));
        }

        let mut needs_flush = false;

        loop {
            match self.poll_read(cx)? {
                Poll::Pending => {
                    // If there's no data to be read and we've written data, try
                    // flushing before returning pending.
                    if needs_flush {
                        // The poll status of the flush isn't relevant, as we
                        // have registered interest in the read (and maybe the
                        // write as well). If the flush did not complete
                        // `self.flushing` is true so that it may be resumed on
                        // the next poll.
                        let _ = self.poll_flush(cx, dst)?;
                    }
                    return Poll::Pending;
                }
                Poll::Ready(BufRead::NotEmpty) | Poll::Ready(BufRead::Read) => {
                    // Write buf to the dst.
                    match self.drain_into(cx, dst)? {
                        // All the buf was written, so continue to read.
                        BufWrite::All(sz) => {
                            debug_assert!(sz > 0);
                            needs_flush = true;
                        }
                        // Only some of the buffered data could be written
                        // before the dst became pending. Try to flush the
                        // written data to get capacity.
                        BufWrite::Partial => {
                            ready!(self.poll_flush(cx, dst))?;
                            // `BufWrite::Partial` matches with `Poll::Pending`
                            // If the flush completed, try writing again to
                            // ensure that we have a notification registered. If
                            // all of the buffered data still cannot be written,
                            // return pending. Otherwise, continue.
                            if let BufWrite::Partial = self.drain_into(cx, dst)? {
                                return Poll::Pending;
                            }
                            needs_flush = false;
                        }
                        BufWrite::BufEmpty => {
                            error!(
                                "{} invalid state: attempted to write from an empty buffer",
                                self.direction
                            );
                            debug_assert!(false, "The write buffer should never be empty");
                            return Poll::Ready(Ok(()));
                        }
                    }
                }
                Poll::Ready(BufRead::Eof) => {
                    self.read_eof = true;
                    trace!("{} shutting down", self.direction);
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
                self.direction,
                self.buf.remaining()
            );
            return Poll::Ready(Ok(BufRead::NotEmpty));
        }
        self.buf.clear();
        trace!("{} reading", self.direction);
        let sz = ready!(poll_read_buf(Pin::new(&mut self.io), cx, &mut self.buf))?;
        trace!("{} read {}B", self.direction, sz);

        if sz > 0 {
            self.progressed = true;
            Poll::Ready(Ok(BufRead::Read))
        } else {
            trace!("{} eof", self.direction);
            self.buf.clear();
            Poll::Ready(Ok(BufRead::Eof))
        }
    }

    fn drain_into<O: AsyncWrite + Unpin>(
        &mut self,
        cx: &mut Context<'_>,
        dst: &mut Reader<O>,
    ) -> Result<BufWrite> {
        let mut sz = 0;

        while self.buf.has_remaining() {
            trace!("{} writing {}B", self.direction, self.buf.remaining());
            let n = match poll_write_buf(Pin::new(&mut dst.io), cx, &mut self.buf)? {
                Poll::Pending => {
                    if sz > 0 {
                        self.progressed = true;
                    }
                    return Ok(BufWrite::Partial);
                }
                Poll::Ready(n) => n,
            };
            trace!("{} wrote {}B", self.direction, n);
            if n == 0 {
                return Err(Error::new(ConnectionAborted, "Connection closed."));
            }
            if self.direction == "src->dst" {
                TX_BYTES.fetch_add(n as u64, Ordering::Relaxed);
            } else {
                RX_BYTES.fetch_add(n as u64, Ordering::Relaxed);
            }
            sz += n;
        }

        if sz == 0 {
            Ok(BufWrite::BufEmpty)
        } else {
            self.progressed = true;
            Ok(BufWrite::All(sz))
        }
    }

    fn poll_flush<O: AsyncWrite + Unpin>(
        &mut self,
        cx: &mut Context<'_>,
        dst: &mut Reader<O>,
    ) -> Poll<Result<()>> {
        trace!("{} flushing", self.direction);
        match Pin::new(&mut dst.io).poll_flush(cx) {
            Poll::Ready(Ok(_)) => {
                trace!("{} flushed", self.direction);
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

    /// Origin closes first (`CLOSE-WAIT` shape on server) and client stays
    /// open and silent: relay must finish within `half_close_timeout` + slack.
    #[tokio::test]
    async fn origin_half_close_idle_teardown() {
        let (mut client_ext, client_in) = tokio::io::duplex(4096);
        let (mut origin_ext, origin_in) = tokio::io::duplex(4096);

        let before = half_close_teardowns();
        let proxy = Proxy::new(client_in, origin_in, 4096)
            .with_half_close_timeout(Some(Duration::from_millis(100)))
            .with_label("server");
        let task = tokio::spawn(async move { std::pin::pin!(proxy).await });

        // Origin half-closes write side (`FIN`), keeps read side open.
        origin_ext.shutdown().await.unwrap();
        // Client observes EOF on its read half, then never closes its write half.
        let mut buf = [0u8; 8];
        assert_eq!(client_ext.read(&mut buf).await.unwrap(), 0);

        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("relay must tear down after half_close_timeout")
            .unwrap()
            .unwrap();
        assert!(half_close_teardowns() > before);
        // Writing to client_ext now fails because client_in was dropped.
        assert!(client_ext.write_all(b"late").await.is_err());
    }

    /// Client half-closes first (`FIN-WAIT-2` shape on server) and origin
    /// never closes or replies: relay must tear down after `half_close_timeout`.
    #[tokio::test]
    async fn client_half_close_idle_teardown() {
        let (mut client_ext, client_in) = tokio::io::duplex(4096);
        let (mut origin_ext, origin_in) = tokio::io::duplex(4096);

        let before = half_close_teardowns();
        let proxy = Proxy::new(client_in, origin_in, 4096)
            .with_half_close_timeout(Some(Duration::from_millis(100)))
            .with_label("server");
        let task = tokio::spawn(async move { std::pin::pin!(proxy).await });

        client_ext.write_all(b"request").await.unwrap();
        client_ext.shutdown().await.unwrap();

        let mut req = [0u8; 7];
        origin_ext.read_exact(&mut req).await.unwrap();
        assert_eq!(&req, b"request");
        // Origin sees client's FIN, then holds origin_ext open forever without sending FIN.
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

    /// Grace is idle-based on the remaining direction, NOT an absolute cap:
    /// a client that half-closes and receives trickle chunks spanning 3x the
    /// grace window completes cleanly without forced teardown.
    #[tokio::test]
    async fn half_close_resets_idle_on_activity() {
        let (mut client_ext, client_in) = tokio::io::duplex(4096);
        let (mut origin_ext, origin_in) = tokio::io::duplex(4096);

        let proxy = Proxy::new(client_in, origin_in, 4096)
            .with_half_close_timeout(Some(Duration::from_millis(150)))
            .with_label("server");
        let task = tokio::spawn(async move { std::pin::pin!(proxy).await });

        client_ext.write_all(b"go").await.unwrap();
        client_ext.shutdown().await.unwrap();

        let mut go = [0u8; 2];
        origin_ext.read_exact(&mut go).await.unwrap();

        // Trickle 6 chunks spaced 60ms apart = 360ms total (> 2x the 150ms bound).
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

    /// Healthy full-duplex relays are NOT affected by `half_close_timeout`:
    /// staying completely silent for 3x the bound with both halves open must
    /// still carry traffic in both directions afterwards.
    #[tokio::test]
    async fn healthy_bidirectional_idle_survives_bound() {
        let (mut client_ext, client_in) = tokio::io::duplex(4096);
        let (mut origin_ext, origin_in) = tokio::io::duplex(4096);

        let proxy = Proxy::new(client_in, origin_in, 4096)
            .with_half_close_timeout(Some(Duration::from_millis(80)))
            .with_label("server");
        let task = tokio::spawn(async move { std::pin::pin!(proxy).await });

        // Silent for > 3x half_close_timeout while both sides remain open.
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
}
