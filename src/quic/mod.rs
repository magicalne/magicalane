pub mod client;
pub mod proto;
pub mod server;
pub mod stream;

pub(crate) const SOCKET_RECV_BUF_SIZE: usize = 26214400;
pub(crate) const SOCKET_SEND_BUF_SIZE: usize = 26214400;

/// Request the kernel socket buffers and say so when the kernel
/// silently caps them: Linux clamps `SO_RCVBUF` to `net.core.rmem_max`
/// (stock 212992), so a 26 MB request ends up as a 416 KB buffer —
/// below the BDP of a long-fat path, which turns download bursts into
/// kernel-level drops (`Udp: RcvbufErrors`) that QUIC then has to
/// retransmit. Observed on the production gateway; the server side
/// had raised the sysctl, the client side had not.
pub(crate) fn set_socket_buffers(socket: &socket2::Socket) -> std::io::Result<()> {
    socket.set_recv_buffer_size(SOCKET_RECV_BUF_SIZE)?;
    socket.set_send_buffer_size(SOCKET_SEND_BUF_SIZE)?;
    let got = socket.recv_buffer_size().unwrap_or(0);
    if got < SOCKET_RECV_BUF_SIZE {
        log::warn!(
            "UDP receive buffer capped at {got} bytes (requested {SOCKET_RECV_BUF_SIZE}): \
             raise net.core.rmem_max (sysctl -w net.core.rmem_max={SOCKET_RECV_BUF_SIZE}) \
             or expect drops under load"
        );
    }
    Ok(())
}

/// Log why a connection died together with its path statistics at that
/// moment. Streams only ever see `ReadError::ConnectionLost`, whose
/// Display is the bare "connection lost" — the actual cause (idle
/// timeout, peer close, reset) and the loss/MTU picture would be
/// invisible without this.
pub(crate) fn spawn_close_watcher(conn: quinn::Connection, role: &'static str) {
    tokio::spawn(async move {
        let reason = conn.closed().await;
        let s = conn.stats();
        log::warn!(
            "quic connection ({role}) closed: {reason:?} | rtt={:?} cwnd={} sent={} lost={} \
             lost_bytes={} congestion_events={} black_holes={} mtu={} udp_tx={} udp_rx={}",
            s.path.rtt,
            s.path.cwnd,
            s.path.sent_packets,
            s.path.lost_packets,
            s.path.lost_bytes,
            s.path.congestion_events,
            s.path.black_holes_detected,
            s.path.current_mtu,
            s.udp_tx.datagrams,
            s.udp_rx.datagrams,
        );
    });
}
