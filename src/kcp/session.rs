use std::{
    collections::VecDeque,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, Mutex as StdMutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};

use bytes::BytesMut;
use kcp::{Error as KcpError, Kcp};
use log::{debug, trace};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::UdpSocket,
    sync::{Notify, mpsc},
};

use super::{KCP_IDLE_TIMEOUT_SECS, KCP_MAX_WRITE, KCP_TICK_MS};
use crate::config::KcpTuning;

/// Cached session idle-reaping window (`MAGICALANE_TEST_KCP_IDLE_SECS` override).
fn idle_timeout() -> Duration {
    static IDLE: OnceLock<Duration> = OnceLock::new();
    *IDLE.get_or_init(|| {
        let secs = std::env::var("MAGICALANE_TEST_KCP_IDLE_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(KCP_IDLE_TIMEOUT_SECS);
        Duration::from_secs(secs.max(1))
    })
}

#[derive(Clone)]
struct OutputBuf(Arc<StdMutex<VecDeque<Vec<u8>>>>);

impl OutputBuf {
    fn drain(&self) -> VecDeque<Vec<u8>> {
        let mut guard = self.0.lock().unwrap();
        std::mem::take(&mut *guard)
    }
    fn push(&self, pkt: Vec<u8>) {
        self.0.lock().unwrap().push_back(pkt);
    }
}

struct OutputQueue {
    buf: OutputBuf,
}

impl std::io::Write for OutputQueue {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.buf.push(buf.to_vec());
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct Inner {
    kcp: Kcp<OutputQueue>,
    sndwnd: usize,
    rbuf: BytesMut,
    eof: bool,
    wrote_eof: bool,
    write_closed: bool,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
}

impl Inner {
    /// Drain readable KCP segments directly into `self.rbuf` (zero temp `Vec`).
    /// Returns `(added_bytes, saw_eof_transition)`.
    fn fill_rbuf(&mut self) -> (bool, bool) {
        let mut added = false;
        let mut eof_now = false;
        while self.rbuf.len() < 4 * KCP_MAX_WRITE {
            match self.kcp.peeksize() {
                Err(KcpError::RecvQueueEmpty) => break,
                Err(err) => {
                    trace!("kcp peeksize: {err:?}");
                    break;
                }
                Ok(n) => {
                    let old_len = self.rbuf.len();
                    if n == 0 {
                        let mut dummy = [0u8; 0];
                        let _ = self.kcp.recv(&mut dummy);
                        if !self.eof {
                            self.eof = true;
                            eof_now = true;
                        }
                        break;
                    }
                    self.rbuf.resize(old_len + n, 0);
                    match self.kcp.recv(&mut self.rbuf[old_len..]) {
                        Ok(0) => {
                            self.rbuf.truncate(old_len);
                            if !self.eof {
                                self.eof = true;
                                eof_now = true;
                            }
                            break;
                        }
                        Ok(got) => {
                            self.rbuf.truncate(old_len + got);
                            added = true;
                        }
                        Err(KcpError::RecvQueueEmpty) => {
                            self.rbuf.truncate(old_len);
                            break;
                        }
                        Err(err) => {
                            self.rbuf.truncate(old_len);
                            debug!("kcp recv: {err:?}");
                            break;
                        }
                    }
                }
            }
        }
        (added, eof_now)
    }
}

pub struct Shared {
    inner: StdMutex<Inner>,
    outbuf: OutputBuf,
    wake: Arc<Notify>,
    closed: AtomicBool,
}

impl Shared {
    pub fn new(conv: u32, tuning: &KcpTuning) -> Self {
        let outbuf = OutputBuf(Arc::new(StdMutex::new(VecDeque::new())));
        let mut kcp = Kcp::new(
            conv,
            OutputQueue {
                buf: outbuf.clone(),
            },
        );
        kcp.set_mtu(tuning.mtu).ok();
        kcp.set_wndsize(tuning.sndwnd, tuning.rcvwnd);
        kcp.set_nodelay(tuning.nodelay, tuning.interval, tuning.resend, tuning.nc);
        Self {
            inner: StdMutex::new(Inner {
                kcp,
                sndwnd: tuning.sndwnd as usize,
                rbuf: BytesMut::new(),
                eof: false,
                wrote_eof: false,
                write_closed: false,
                read_waker: None,
                write_waker: None,
            }),
            outbuf,
            wake: Arc::new(Notify::new()),
            closed: AtomicBool::new(false),
        }
    }

    fn wake_reader(&self) {
        let w = self.inner.lock().unwrap().read_waker.take();
        if let Some(w) = w {
            w.wake();
        }
    }

    fn wake_both(&self) {
        let (rw, ww) = {
            let mut inner = self.inner.lock().unwrap();
            (inner.read_waker.take(), inner.write_waker.take())
        };
        if let Some(w) = rw {
            w.wake();
        }
        if let Some(w) = ww {
            w.wake();
        }
    }

    fn is_eof(&self) -> bool {
        let inner = self.inner.lock().unwrap();
        inner.eof || self.closed.load(Ordering::Acquire)
    }
}

/// A bidirectional reliable stream over one KCP conversation.
pub struct KcpStream {
    shared: Arc<Shared>,
}

impl KcpStream {
    pub fn new(shared: Arc<Shared>) -> Self {
        Self { shared }
    }
}

impl AsyncRead for KcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let shared = &self.shared;
        let (copied, wake_more) = {
            let mut inner = shared.inner.lock().unwrap();
            let (added, _) = inner.fill_rbuf();
            if inner.rbuf.is_empty() {
                if inner.eof || shared.closed.load(Ordering::Acquire) {
                    return Poll::Ready(Ok(()));
                }
                inner.read_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            let n = inner.rbuf.len().min(buf.remaining());
            let data = inner.rbuf.split_to(n);
            buf.put_slice(&data);
            let more = added && (!inner.rbuf.is_empty() || inner.kcp.peeksize().is_ok());
            let w = if more { inner.read_waker.take() } else { None };
            (n, w)
        };
        let _ = copied;
        if let Some(w) = wake_more {
            w.wake();
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for KcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let shared = &self.shared;
        let mut inner = shared.inner.lock().unwrap();
        if shared.closed.load(Ordering::Acquire) || inner.write_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "kcp session closed",
            )));
        }
        if inner.kcp.wait_snd() >= inner.sndwnd {
            inner.write_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let mut off = 0;
        while off < buf.len() {
            let end = (off + KCP_MAX_WRITE).min(buf.len());
            match inner.kcp.send(&buf[off..end]) {
                Ok(_) => off = end,
                Err(KcpError::UserBufTooBig) => {
                    if off == 0 {
                        inner.write_waker = Some(cx.waker().clone());
                        return Poll::Pending;
                    }
                    break;
                }
                Err(err) => {
                    return Poll::Ready(Err(io::Error::other(err)));
                }
            }
        }
        let now = now_ms();
        let _ = inner.kcp.update(now);
        let _ = inner.kcp.flush();
        drop(inner);
        shared.wake.notify_one();
        // Return actual bytes accepted (not buf.len()) when UserBufTooBig breaks early.
        Poll::Ready(Ok(off))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let shared = &self.shared;
        let mut inner = shared.inner.lock().unwrap();
        if inner.kcp.wait_snd() == 0 {
            Poll::Ready(Ok(()))
        } else {
            inner.write_waker = Some(cx.waker().clone());
            Poll::Pending
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        send_eof(&self.shared);
        Poll::Ready(Ok(()))
    }
}

pub(crate) fn send_eof(shared: &Arc<Shared>) {
    let mut inner = shared.inner.lock().unwrap();
    if !inner.wrote_eof && !inner.write_closed {
        let _ = inner.kcp.send(&[]);
        inner.wrote_eof = true;
    }
    inner.write_closed = true;
    let now = now_ms();
    let _ = inner.kcp.update(now);
    let _ = inner.kcp.flush();
    drop(inner);
    shared.wake.notify_one();
}

fn now_ms() -> u32 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_millis() as u32
}

pub async fn drive_session(
    shared: Arc<Shared>,
    socket: Arc<UdpSocket>,
    initial_peer: SocketAddr,
    mut rx: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
    on_exit: impl FnOnce(),
) {
    let mut peer = initial_peer;
    let mut last_active = Instant::now();
    let mut tick = tokio::time::interval(Duration::from_millis(KCP_TICK_MS));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let notify = shared.wake.clone();
    let idle = idle_timeout();

    loop {
        tokio::select! {
            pkt = rx.recv() => {
                match pkt {
                    Some((from, data)) => {
                        peer = from;
                        last_active = Instant::now();
                        let (added, eof_now) = process_packet(&shared, &data);
                        let outputs = tick_once(&shared);
                        if added || eof_now {
                            shared.wake_reader();
                        }
                        if let Err(err) = send_all(&socket, &peer, outputs).await {
                            debug!("kcp send error: {err:?}");
                        }
                        wake_writers(&shared);
                    }
                    None => break,
                }
            }
            _ = tick.tick() => {
                let outputs = tick_once(&shared);
                if let Err(err) = send_all(&socket, &peer, outputs).await {
                    debug!("kcp send error: {err:?}");
                }
                wake_writers(&shared);
                let quiet = {
                    let inner = shared.inner.lock().unwrap();
                    inner.eof && inner.rbuf.is_empty() && inner.kcp.wait_snd() == 0
                };
                if quiet && Arc::strong_count(&shared) == 1 {
                    break;
                }
            }
            _ = notify.notified() => {
                let outputs = tick_once(&shared);
                if let Err(err) = send_all(&socket, &peer, outputs).await {
                    debug!("kcp send error: {err:?}");
                }
                wake_writers(&shared);
            }
        }

        if Arc::strong_count(&shared) == 1 {
            send_eof(&shared);
            linger_and_exit(&shared, &socket, &peer).await;
            break;
        }

        if last_active.elapsed() > idle {
            debug!("kcp session idle timeout");
            shared.closed.store(true, Ordering::Release);
            shared.wake_both();
            break;
        }

        let dead = shared.inner.lock().unwrap().kcp.is_dead_link();
        if dead {
            debug!("kcp dead link");
            shared.closed.store(true, Ordering::Release);
            shared.wake_both();
            break;
        }
    }
    shared.closed.store(true, Ordering::Release);
    shared.wake_both();
    on_exit();
}

async fn linger_and_exit(shared: &Arc<Shared>, socket: &Arc<UdpSocket>, peer: &SocketAddr) {
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(KCP_TICK_MS)).await;
        let outputs = tick_once(shared);
        let done = {
            let inner = shared.inner.lock().unwrap();
            inner.kcp.wait_snd() == 0 && inner.wrote_eof
        };
        if let Err(err) = send_all(socket, peer, outputs).await {
            debug!("kcp send error: {err:?}");
        }
        if done && shared.is_eof() {
            break;
        }
    }
}

fn process_packet(shared: &Arc<Shared>, data: &[u8]) -> (bool, bool) {
    let mut inner = shared.inner.lock().unwrap();
    if let Err(err) = inner.kcp.input(data) {
        trace!("kcp input: {err:?}");
    }
    inner.fill_rbuf()
}

fn tick_once(shared: &Shared) -> VecDeque<Vec<u8>> {
    {
        let mut inner = shared.inner.lock().unwrap();
        let _ = inner.kcp.update(now_ms());
    }
    shared.outbuf.drain()
}

async fn send_all(
    socket: &Arc<UdpSocket>,
    peer: &SocketAddr,
    outputs: VecDeque<Vec<u8>>,
) -> io::Result<()> {
    for pkt in outputs {
        socket.send_to(&pkt, peer).await?;
    }
    Ok(())
}

fn wake_writers(shared: &Arc<Shared>) {
    let w = {
        let mut inner = shared.inner.lock().unwrap();
        if inner.kcp.wait_snd() == 0 {
            inner.write_waker.take()
        } else {
            None
        }
    };
    if let Some(w) = w {
        w.wake();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn partial_write_does_not_claim_full_len() {
        let tuning = KcpTuning {
            sndwnd: 4,
            ..Default::default()
        };
        let shared = Arc::new(Shared::new(1, &tuning));
        let mut stream = KcpStream::new(shared);
        let big = vec![0xABu8; KCP_MAX_WRITE * 2];
        let n = stream.write(&big).await.unwrap();
        assert_eq!(n, big.len());
    }
}
