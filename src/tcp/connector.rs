//! Client side of the TCP+TLS transport: one TLS connection per proxy
//! connection, authenticated with the shared password.

use std::{io, net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};

use tokio::net::TcpStream;

use crate::{
    build_root_store,
    connector::Connector,
    error::{Error, Result},
    io_util::{MaybeTls, write_addr_frame, write_auth_frame},
    socks5::proto::Addr,
};

use super::ALPN_TCP;

/// A client-side transport stream: TLS-wrapped or plain TCP.
pub type TcpTunnelStream = MaybeTls<TcpStream, tokio_rustls::client::TlsStream<TcpStream>>;

#[derive(Clone)]
pub struct TcpConnector {
    remote: SocketAddr,
    server_name: Arc<str>,
    tls: bool,
    tls_connector: Option<Arc<tokio_rustls::TlsConnector>>,
    passwd: Arc<[u8]>,
}

impl TcpConnector {
    pub fn new(
        host: &str,
        port: u16,
        cert_path: Option<PathBuf>,
        passwd: Vec<u8>,
        tls: bool,
    ) -> Result<Self> {
        Self::new_with_opts(host, port, cert_path, None, None, passwd, tls)
    }

    pub fn new_with_opts(
        host: &str,
        port: u16,
        cert_path: Option<PathBuf>,
        ca_pem: Option<String>,
        pinned_ip: Option<std::net::IpAddr>,
        passwd: Vec<u8>,
        tls: bool,
    ) -> Result<Self> {
        use std::net::ToSocketAddrs;
        let remote = match pinned_ip {
            Some(ip) => SocketAddr::new(ip, port),
            None => {
                let mut addrs: Vec<SocketAddr> = (host, port).to_socket_addrs()?.collect();
                addrs.sort_by_key(|a| !a.is_ipv4());
                *addrs
                    .first()
                    .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no address"))?
            }
        };
        let tls_connector = if tls {
            let roots = build_root_store(cert_path.as_deref(), ca_pem.as_deref())?;
            let mut cfg = crate::tls_client_config_builder()
                .with_root_certificates(roots)
                .with_no_client_auth();
            cfg.alpn_protocols = ALPN_TCP.iter().map(|p| p.to_vec()).collect();
            let connector: tokio_rustls::TlsConnector = Arc::new(cfg).into();
            Some(Arc::new(connector))
        } else {
            None
        };
        Ok(Self {
            remote,
            server_name: Arc::from(host),
            tls,
            tls_connector,
            passwd: Arc::from(passwd),
        })
    }
}

const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);

fn map_handshake_err(e: Error) -> io::Error {
    match e {
        Error::WrongPassword => io::Error::new(io::ErrorKind::PermissionDenied, "wrong password"),
        Error::OpenRemoteAddrError => {
            io::Error::new(io::ErrorKind::ConnectionRefused, "remote refused")
        }
        Error::IoError(io) => io,
        other => io::Error::other(other.to_string()),
    }
}

impl Connector for TcpConnector {
    type Connection = TcpTunnelStream;

    async fn connect(&self, a: Addr) -> io::Result<Self::Connection> {
        tokio::time::timeout(CONNECT_TIMEOUT, async {
            let tcp = TcpStream::connect(self.remote).await?;
            tcp.set_nodelay(true).ok();
            let mut io = if self.tls {
                let connector = self
                    .tls_connector
                    .as_ref()
                    .ok_or_else(|| io::Error::other("missing tls config"))?;
                let dns_name = rustls::pki_types::ServerName::try_from(self.server_name.as_ref())
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad sni"))?
                    .to_owned();
                MaybeTls::Tls(Box::new(connector.connect(dns_name, tcp).await?))
            } else {
                MaybeTls::Plain(tcp)
            };
            write_auth_frame(&mut io, &self.passwd)
                .await
                .map_err(map_handshake_err)?;
            write_addr_frame(&mut io, &a)
                .await
                .map_err(map_handshake_err)?;
            Ok(io)
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "tcp transport handshake timeout"))?
    }
}
