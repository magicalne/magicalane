use std::{
    fs, io,
    net::{IpAddr, SocketAddr, ToSocketAddrs},
    path::PathBuf,
    sync::Arc,
};

use log::trace;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::sync::Mutex;

use crate::{
    config::QuicTuning,
    error::{Error, Result},
    quic::stream,
    socks5::proto::Addr,
    transport_config,
};

/// Upper bound on the relay-open handshake (open_bi + address + the
/// server's TCP connect to the destination). The server bounds its own
/// connect, so this only fires when the connection is wedged — e.g.
/// `open_bi` pending at the stream cap — and turns a silent hang into
/// an error the caller can report.
const RELAY_OPEN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

/// How long a relay open may go without the connection receiving a
/// single packet before the connection is declared stalled. A healthy
/// server acknowledges the address frame within an RTT (loss recovery
/// retransmits within well under a second), so "nothing received at
/// all" means the peer no longer knows this connection: a restarted
/// server never ACKs it, sends no CONNECTION_CLOSE and has a new
/// stateless-reset key. Waiting the full relay-open bound for that
/// would make the first request after a server restart a 20 s one.
const STALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const STALL_CHECK_INTERVAL: std::time::Duration = std::time::Duration::from_millis(500);

/// Upper bound on establishing a fresh connection (handshake + password
/// auth). quinn's own limit is the idle timeout (60 s) while the cache
/// lock is held, so a blacked-out path would queue every relay open
/// behind a minute-long attempt; fail fast and let the next open retry.
const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Handle used by the socks5 server to open relay streams over QUIC.
///
/// Maintains a single shared QUIC connection; the first bi-stream of a
/// connection performs the password handshake, every subsequent one is a
/// relay stream (see `quic/stream.rs`).
#[derive(Clone)]
pub struct ClientActorHndler {
    inner: Arc<ClientInner>,
}

struct ClientInner {
    endpoint: quinn::Endpoint,
    remote_addr: SocketAddr,
    server_name: String,
    passwd: Vec<u8>,
    conn: Mutex<Option<quinn::Connection>>,
}

impl ClientActorHndler {
    pub async fn new(
        server_name: String,
        port: u16,
        cert_path: Option<PathBuf>,
        passwd: Vec<u8>,
        tuning: Option<QuicTuning>,
    ) -> Result<Self> {
        Self::new_with_opts(server_name, port, cert_path, None, None, passwd, tuning).await
    }

    pub async fn new_with_opts(
        server_name: String,
        port: u16,
        cert_path: Option<PathBuf>,
        ca_pem: Option<String>,
        pinned_ip: Option<IpAddr>,
        passwd: Vec<u8>,
        tuning: Option<QuicTuning>,
    ) -> Result<Self> {
        let roots = crate::build_root_store(cert_path.as_deref(), ca_pem.as_deref())?;
        let mut tls_config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls_config.alpn_protocols = crate::ALPN_QUIC.iter().map(|p| p.to_vec()).collect();
        let mut quinn_config = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(tls_config)?,
        ));
        quinn_config.transport_config(transport_config(tuning.as_ref()));

        let remote_addr = match pinned_ip {
            Some(ip) => SocketAddr::new(ip, port),
            None => (server_name.as_str(), port)
                .to_socket_addrs()?
                .next()
                .ok_or(Error::UnknownRemoteHost)?,
        };
        trace!(
            "Connect remote: {:?}, server name: {:?}",
            &remote_addr, &server_name
        );

        let bind = SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0);
        let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
        let _ = socket.set_only_v6(false); // dual-stack: accept IPv4
        socket.bind(&bind.into())?;
        socket.set_nonblocking(true)?;
        super::set_socket_buffers(&socket)?;
        let mut endpoint = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            None,
            socket.into(),
            quinn::default_runtime().unwrap(),
        )?;
        endpoint.set_default_client_config(quinn_config);

        Ok(Self {
            inner: Arc::new(ClientInner {
                endpoint,
                remote_addr,
                server_name,
                passwd,
                conn: Mutex::new(None),
            }),
        })
    }

    /// Drop any cached QUIC connection (e.g. on Wi-Fi <-> cellular handover)
    /// so the next relay opens immediately on the new network path.
    pub async fn reset_connection(&self) {
        let mut guard = self.inner.conn.lock().await;
        if let Some(conn) = guard.take() {
            conn.close(0u32.into(), b"network changed");
        }
    }

    /// Open a new relay stream to `addr`, (re)connecting and authenticating as needed.
    /// Consumes `self` (a cheap handle) so the returned future is 'static.
    pub async fn open_bi(self, addr: Addr) -> io::Result<super::stream::QuicStream> {
        self.inner.open_relay(addr).await
    }
}

impl ClientInner {
    async fn get_conn(&self) -> Result<quinn::Connection> {
        let mut guard = self.conn.lock().await;
        // A cached connection that already died is dropped here instead
        // of being handed out once more: every stream would fail its
        // first attempt on it before the retry below.
        if let Some(conn) = guard.as_ref() {
            if conn.close_reason().is_none() {
                return Ok(conn.clone());
            }
            *guard = None;
        }
        let connecting = self.endpoint.connect(self.remote_addr, &self.server_name)?;
        let conn = match tokio::time::timeout(HANDSHAKE_TIMEOUT, connecting).await {
            Ok(Ok(conn)) => conn,
            Ok(Err(e)) => return Err(Error::QuinnConnectionError(e)),
            Err(_) => return Err(Error::ConnectTimeout),
        };
        stream::authenticate(&conn, &self.passwd).await?;
        super::spawn_close_watcher(conn.clone(), "client");
        *guard = Some(conn.clone());
        Ok(conn)
    }

    /// One relay-open attempt. Returns the connection used (for the
    /// retry path to tell "this connection died" from "a newer one is
    /// already cached") together with the result.
    async fn open_relay_attempt(
        &self,
        addr: &Addr,
    ) -> (
        Option<quinn::Connection>,
        crate::error::Result<super::stream::QuicStream>,
    ) {
        match self.get_conn().await {
            Err(e) => (None, Err(e)),
            Ok(conn) => {
                let r = open_bounded(&conn, addr).await;
                (Some(conn), r)
            }
        }
    }

    async fn open_relay(&self, addr: Addr) -> io::Result<super::stream::QuicStream> {
        // Full chain in the error text: `ReadError::ConnectionLost` Displays
        // as a bare "connection lost" and hides the cause.
        let describe = |e: crate::error::Error| io::Error::other(format!("{e:?}"));
        let (conn, first) = self.open_relay_attempt(&addr).await;
        match first {
            Ok(s) => Ok(s),
            // This stream's problem (slow/unreachable destination, relay
            // timeout): the connection is fine and stays cached.
            Err(e) if !is_connection_level(&e) => {
                log::debug!("relay open to {addr:?} failed (connection kept): {e:?}");
                Err(describe(e))
            }
            // Connection may have died between check and use - retry once on
            // a fresh one. Only drop the cached connection if it is the one
            // that failed; a concurrent relay may already have replaced it
            // with a healthy one.
            Err(e) => {
                log::debug!(
                    "relay open to {addr:?} failed on a dead connection: {e:?}; retrying fresh"
                );
                let mut guard = self.conn.lock().await;
                if let (Some(cached), Some(failed)) = (guard.as_ref(), conn.as_ref()) {
                    if cached.stable_id() == failed.stable_id() {
                        *guard = None;
                    }
                }
                drop(guard);
                self.open_relay_attempt(&addr).await.1.map_err(describe)
            }
        }
    }
}

/// Drive one relay open under two bounds, told apart by the live
/// connection's receive counter (quinn `ConnectionStats::udp_rx`):
/// nothing received since the attempt began for `STALL_TIMEOUT` →
/// `ConnectionStalled` (path dead or peer gone); traffic flowing but no
/// flag for `RELAY_OPEN_TIMEOUT` → `RelayOpenTimeout` (slow or
/// unreachable destination on a healthy connection).
async fn open_bounded(
    conn: &quinn::Connection,
    addr: &Addr,
) -> crate::error::Result<super::stream::QuicStream> {
    let rx_before = conn.stats().udp_rx.datagrams;
    let fut = stream::open_relay_stream(conn, addr);
    tokio::pin!(fut);
    let started = std::time::Instant::now();
    let mut tick = tokio::time::interval(STALL_CHECK_INTERVAL);
    loop {
        tokio::select! {
            r = &mut fut => return r,
            _ = tick.tick() => {
                let elapsed = started.elapsed();
                if elapsed >= STALL_TIMEOUT && conn.stats().udp_rx.datagrams == rx_before {
                    return Err(Error::ConnectionStalled);
                }
                if elapsed >= RELAY_OPEN_TIMEOUT {
                    return Err(Error::RelayOpenTimeout);
                }
            }
        }
    }
}

/// Whether a relay-open failure says something about the *connection*
/// (dead or dying: discard it and retry on a fresh one) rather than
/// about this one stream (slow or unreachable destination, stream cap:
/// the connection is fine and must be kept).
fn is_connection_level(e: &Error) -> bool {
    matches!(
        e,
        Error::QuinnConnectionError(_)
            | Error::QuinnConnectingError(_)
            | Error::ConnectionStalled
            | Error::ConnectTimeout
            | Error::QuinnWriteError(quinn::WriteError::ConnectionLost(_))
            | Error::QuinnReadError(quinn::ReadError::ConnectionLost(_))
            | Error::QuinnReadExactError(quinn::ReadExactError::ReadError(
                quinn::ReadError::ConnectionLost(_)
            ))
    )
}

/// Kept for API compatibility with previous versions.
pub fn read_cert(path: &std::path::Path) -> io::Result<Vec<u8>> {
    fs::read(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_connection_level_failures_discard_the_connection() {
        let lost = |e: quinn::ConnectionError| {
            Error::QuinnReadExactError(quinn::ReadExactError::ReadError(
                quinn::ReadError::ConnectionLost(e),
            ))
        };
        assert!(is_connection_level(&lost(quinn::ConnectionError::TimedOut)));
        assert!(is_connection_level(&Error::QuinnConnectionError(
            quinn::ConnectionError::LocallyClosed
        )));
        assert!(is_connection_level(&Error::QuinnWriteError(
            quinn::WriteError::ConnectionLost(quinn::ConnectionError::Reset)
        )));
        // Nothing received for a whole relay-open window: stalled path.
        assert!(is_connection_level(&Error::ConnectionStalled));
        assert!(is_connection_level(&Error::ConnectTimeout));
        // Stream-level: the destination was slow/unreachable, the stream
        // got reset, or the handshake timed out — the connection is fine.
        assert!(!is_connection_level(&Error::RelayOpenTimeout));
        assert!(!is_connection_level(&Error::OpenRemoteAddrError));
        assert!(!is_connection_level(&Error::QuinnReadExactError(
            quinn::ReadExactError::ReadError(quinn::ReadError::Reset(0u32.into()))
        )));
        assert!(!is_connection_level(&Error::QuinnWriteError(
            quinn::WriteError::Stopped(0u32.into())
        )));
    }
}
