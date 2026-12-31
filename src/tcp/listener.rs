//! Server side of the TCP+TLS transport: accept TLS (or plain) TCP
//! connections, authenticate, then reuse the generic relay handler.

use std::{path::PathBuf, sync::Arc, time::Duration};

use log::{debug, info, trace};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
};

use crate::{
    config::RelayTuning,
    connector::Connector,
    error::{Error, Result},
    io_util::verify_auth_frame,
    load_private_cert, load_private_key,
    quic::server::stream::handle_stream,
};

use super::ALPN_TCP;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

pub struct Server<C> {
    connector: C,
    acceptor: Option<Arc<tokio_rustls::TlsAcceptor>>,
    passwd: Arc<[u8]>,
    bandwidth: usize,
    port: u16,
    relay: RelayTuning,
}

impl<C> Server<C> {
    pub fn new(
        connector: C,
        key_cert: (PathBuf, PathBuf),
        port: u16,
        passwd: String,
        bandwidth: usize,
        tls: bool,
    ) -> Result<Self> {
        let acceptor = if tls {
            let (key, cert) = key_cert;
            info!("tcp-transport tls key: {:?}, cert: {:?}", key, cert);
            let key = load_private_key(key.as_path())?;
            let chain = load_private_cert(cert.as_path())?;
            let mut cfg = crate::tls_server_config_builder()
                .with_no_client_auth()
                .with_single_cert(chain, key)?;
            cfg.alpn_protocols = ALPN_TCP.iter().map(|p| p.to_vec()).collect();
            let acceptor: tokio_rustls::TlsAcceptor = Arc::new(cfg).into();
            Some(Arc::new(acceptor))
        } else {
            None
        };
        Ok(Self {
            connector,
            acceptor,
            passwd: Arc::from(passwd.into_bytes()),
            bandwidth,
            port,
            relay: RelayTuning::default(),
        })
    }

    pub fn with_relay_tuning(mut self, relay: RelayTuning) -> Self {
        self.relay = relay;
        self
    }

    pub async fn run(self) -> Result<()>
    where
        C: Connector + 'static,
    {
        let port = self.port;
        let listener = TcpListener::bind(format!("[::]:{port}")).await?;
        info!("tcp-transport server listening on [::]:{port}");
        loop {
            let (tcp, peer) = match listener.accept().await {
                Ok(v) => v,
                Err(err) => {
                    debug!("tcp-transport accept error: {err}");
                    continue;
                }
            };
            tcp.set_nodelay(true).ok();
            let _ = crate::connector::apply_tcp_keepalive(&tcp, &self.relay);
            let connector = self.connector.clone();
            let acceptor = self.acceptor.clone();
            let passwd = self.passwd.clone();
            let bandwidth = self.bandwidth;
            let half_close = self.relay.half_close_duration();
            tokio::spawn(async move {
                if let Err(err) =
                    handle_conn(tcp, acceptor, connector, passwd, bandwidth, half_close).await
                {
                    trace!("tcp-transport {peer} error: {err}");
                }
            });
        }
    }
}

async fn handle_conn<C>(
    tcp: tokio::net::TcpStream,
    acceptor: Option<Arc<tokio_rustls::TlsAcceptor>>,
    connector: C,
    passwd: Arc<[u8]>,
    bandwidth: usize,
    half_close: Option<Duration>,
) -> std::io::Result<()>
where
    C: Connector + 'static,
{
    match acceptor {
        Some(acceptor) => {
            let tls = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp))
                .await
                .map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::TimedOut, "handshake timeout")
                })??;
            auth_and_relay(tls, connector, passwd, bandwidth, half_close).await
        }
        None => auth_and_relay(tcp, connector, passwd, bandwidth, half_close).await,
    }
}

async fn auth_and_relay<IO, C>(
    mut io: IO,
    connector: C,
    passwd: Arc<[u8]>,
    bandwidth: usize,
    half_close: Option<Duration>,
) -> std::io::Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    C: Connector + 'static,
{
    match verify_auth_frame(&mut io, &passwd).await {
        Ok(()) => {}
        Err(Error::WrongPassword) => {
            debug!("tcp-transport wrong password");
            return Ok(());
        }
        Err(Error::IoError(e)) => return Err(e),
        Err(e) => return Err(std::io::Error::other(e.to_string())),
    }
    handle_stream(io, &connector, bandwidth, half_close)
        .await
        .map_err(|e| std::io::Error::other(e.to_string()))
}
