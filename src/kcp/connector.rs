use std::{
    io,
    net::{IpAddr, SocketAddr, ToSocketAddrs},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use log::trace;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::{net::UdpSocket, spawn, sync::mpsc};

use crate::{
    config::KcpTuning,
    connector::Connector,
    error::Result,
    io_util::{MaybeTls, write_addr_frame, write_auth_frame},
    kcp::session::{self, KcpStream},
    socks5::proto::Addr,
};

use super::ALPN_KCP;

/// TLS-wrapped or plain KCP client stream.
pub type EitherKcpStream = MaybeTls<KcpStream, tokio_rustls::client::TlsStream<KcpStream>>;

/// Client-side KCP transport connector with a pre-authenticated session pool.
#[derive(Clone)]
pub struct KcpConnector {
    remote: SocketAddr,
    server_name: Arc<str>,
    tls: Option<Arc<tokio_rustls::TlsConnector>>,
    passwd: Arc<[u8]>,
    tuning: KcpTuning,
    pool: Arc<tokio::sync::Mutex<Vec<EitherKcpStream>>>,
}

impl KcpConnector {
    pub fn new(
        server_name: String,
        port: u16,
        ca_path: Option<PathBuf>,
        passwd: Vec<u8>,
        tls: bool,
        tuning: Option<KcpTuning>,
    ) -> Result<Self> {
        Self::new_with_opts(server_name, port, ca_path, None, None, passwd, tls, tuning)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_with_opts(
        server_name: String,
        port: u16,
        ca_path: Option<PathBuf>,
        ca_pem: Option<String>,
        pinned_ip: Option<IpAddr>,
        passwd: Vec<u8>,
        tls: bool,
        tuning: Option<KcpTuning>,
    ) -> Result<Self> {
        let remote = match pinned_ip {
            Some(ip) => SocketAddr::new(ip, port),
            None => (server_name.as_str(), port)
                .to_socket_addrs()?
                .find(|a| a.is_ipv4())
                .ok_or(crate::error::Error::UnknownRemoteHost)?,
        };
        let connector = if tls {
            let roots = crate::build_root_store(ca_path.as_deref(), ca_pem.as_deref())?;
            let mut cfg = crate::tls_client_config_builder()
                .with_root_certificates(roots)
                .with_no_client_auth();
            cfg.alpn_protocols = ALPN_KCP.iter().map(|p| p.to_vec()).collect();
            Some(Arc::new(tokio_rustls::TlsConnector::from(Arc::new(cfg))))
        } else {
            None
        };
        Ok(Self {
            remote,
            server_name: Arc::from(server_name),
            tls: connector,
            passwd: Arc::from(passwd),
            tuning: tuning.unwrap_or_default(),
            pool: Arc::new(tokio::sync::Mutex::new(Vec::new())),
        })
    }

    pub async fn reset_pool(&self) {
        self.pool.lock().await.clear();
    }

    pub fn prewarm(&self) {
        let this = self.clone();
        tokio::spawn(async move {
            loop {
                let need = {
                    let pool = this.pool.lock().await;
                    4usize.saturating_sub(pool.len())
                };
                for _ in 0..need {
                    const PREWARM_TIMEOUT: Duration = Duration::from_secs(10);
                    match tokio::time::timeout(
                        PREWARM_TIMEOUT,
                        open_kcp_session(
                            this.remote,
                            &this.server_name,
                            this.tls.clone(),
                            &this.passwd,
                            None,
                            &this.tuning,
                        ),
                    )
                    .await
                    {
                        Ok(Ok(session)) => {
                            this.pool.lock().await.push(session);
                        }
                        Ok(Err(_)) | Err(_) => {
                            tokio::time::sleep(Duration::from_millis(500)).await;
                        }
                    }
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        });
    }
}

impl Connector for KcpConnector {
    type Connection = EitherKcpStream;

    async fn connect(&self, a: Addr) -> io::Result<Self::Connection> {
        const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
        let pooled = self.pool.lock().await.pop();
        if let Some(mut stream) = pooled {
            let ok =
                tokio::time::timeout(HANDSHAKE_TIMEOUT, write_addr_frame(&mut stream, &a)).await;
            match ok {
                Ok(Ok(())) => return Ok(stream),
                Ok(Err(crate::error::Error::OpenRemoteAddrError)) => {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        "remote refused",
                    ));
                }
                Ok(Err(e)) => {
                    log::debug!("kcp: pooled session dead ({e}); full handshake");
                }
                Err(_) => {
                    log::debug!("kcp: pooled session stale (timeout); full handshake");
                }
            }
        }
        match tokio::time::timeout(
            HANDSHAKE_TIMEOUT * 2,
            open_kcp_session(
                self.remote,
                &self.server_name,
                self.tls.clone(),
                &self.passwd,
                Some(&a),
                &self.tuning,
            ),
        )
        .await
        {
            Ok(Ok(s)) => Ok(s),
            Ok(Err(e)) => Err(io::Error::other(e.to_string())),
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "kcp connect timeout",
            )),
        }
    }
}

fn spawn_session_receiver(
    socket: Arc<UdpSocket>,
    remote: SocketAddr,
    tx: mpsc::Sender<(SocketAddr, Vec<u8>)>,
) -> tokio::sync::watch::Sender<bool> {
    let (dead_tx, mut dead_rx) = tokio::sync::watch::channel(false);
    spawn(async move {
        // KCP MTU is <= 1400 B; a 2 KiB stack buffer avoids pinning 64 KiB per session.
        let mut buf = [0u8; 2048];
        loop {
            tokio::select! {
                res = socket.recv_from(&mut buf) => {
                    let Ok((n, from)) = res else { break };
                    if from != remote {
                        continue;
                    }
                    if tx.send((from, buf[..n].to_vec())).await.is_err() {
                        break;
                    }
                }
                _ = dead_rx.changed() => break,
            }
        }
    });
    dead_tx
}

/// Open a KCP (+ optional TLS) session, authenticate with `passwd`, and
/// optionally request relay to `addr`.
async fn open_kcp_session(
    remote: SocketAddr,
    server_name: &str,
    tls: Option<Arc<tokio_rustls::TlsConnector>>,
    passwd: &[u8],
    addr: Option<&Addr>,
    tuning: &KcpTuning,
) -> Result<EitherKcpStream> {
    let bind = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0);
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.bind(&bind.into())?;
    socket.set_nonblocking(true)?;
    let std_socket: std::net::UdpSocket = socket.into();
    let socket = Arc::new(UdpSocket::from_std(std_socket)?);

    let conv: u32 = rand::random_range(1..u32::MAX);
    let shared = Arc::new(session::Shared::new(conv, tuning));
    let (tx, rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(256);

    let dead_tx = spawn_session_receiver(socket.clone(), remote, tx);

    let stream = KcpStream::new(shared.clone());
    spawn(session::drive_session(
        shared,
        socket,
        remote,
        rx,
        move || {
            let _ = dead_tx.send(true);
        },
    ));

    let mut io = match tls {
        Some(connector) => {
            let name = rustls_pki_types::ServerName::try_from(server_name)?.to_owned();
            MaybeTls::Tls(Box::new(connector.connect(name, stream).await?))
        }
        None => MaybeTls::Plain(stream),
    };

    write_auth_frame(&mut io, passwd).await?;
    trace!("kcp password accepted");

    if let Some(addr) = addr {
        write_addr_frame(&mut io, addr).await?;
        trace!("kcp relay accepted");
    }
    Ok(io)
}
