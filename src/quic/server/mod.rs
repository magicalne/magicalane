use std::{
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::Arc,
};

use log::info;
use pin_project::pin_project;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    spawn,
};

use crate::connector::Connector;
use crate::{
    ALPN_QUIC,
    config::{QuicTuning, RelayTuning},
    error::Result,
    load_private_cert, load_private_key,
    quic::server::conn::Connection,
    transport_config,
};

pub mod conn;
pub mod stream;

#[pin_project]
pub struct Server<C> {
    connector: C,
    passwd: Vec<u8>,
    endpoint: quinn::Endpoint,
    bandwidth: usize,
    relay: RelayTuning,
}

impl<C> Server<C> {
    pub fn new(
        connector: C,
        key_cert: (PathBuf, PathBuf),
        port: u16,
        passwd: String,
        bandwidth: usize,
        tuning: Option<QuicTuning>,
    ) -> Result<Self> {
        let (key, cert) = key_cert;
        info!("key path: {:?}", &key);
        info!("cert path: {:?}", &cert);
        let key = load_private_key(key.as_path())?;
        let cert_chain = load_private_cert(cert.as_path())?;
        let mut server_config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(cert_chain, key)?;
        server_config.alpn_protocols = ALPN_QUIC.iter().map(|p| p.to_vec()).collect();
        let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(server_config)?,
        ));
        server_config.transport_config(transport_config(tuning.as_ref()));
        let addr = SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), port);
        let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
        let _ = socket.set_only_v6(false); // dual-stack: accept IPv4
        info!("Server bind: {:?}", &addr);
        socket.bind(&addr.into())?;
        socket.set_nonblocking(true)?;
        super::set_socket_buffers(&socket)?;
        let endpoint = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            Some(server_config),
            socket.into(),
            quinn::default_runtime().unwrap(),
        )?;
        let passwd = passwd.into_bytes();
        Ok(Self {
            connector,
            passwd,
            endpoint,
            bandwidth,
            relay: RelayTuning::default(),
        })
    }

    pub fn with_relay_tuning(mut self, relay: RelayTuning) -> Self {
        self.relay = relay;
        self
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }
}

impl<C, IO> Server<C>
where
    IO: AsyncRead + AsyncWrite + Unpin + 'static,
    C: Connector<Connection = IO> + Send + 'static,
{
    pub async fn run(&mut self) -> Result<()> {
        // Debug counters (env MAGICALANE_DEBUG_COUNTERS=1): log
        // accepted-connection total and live connections so teardown
        // retention is visible from the outside (issue #29 tooling).
        let counters = std::env::var("MAGICALANE_DEBUG_COUNTERS")
            .map(|v| v == "1")
            .unwrap_or(false);
        if counters {
            let endpoint = self.endpoint.clone();
            spawn(async move {
                let mut tick = tokio::time::interval(std::time::Duration::from_secs(10));
                loop {
                    tick.tick().await;
                    log::info!(
                        "counters: open_connections={} active_relays={} half_close_teardowns={}",
                        endpoint.open_connections(),
                        crate::proxy::active_relays(),
                        crate::proxy::half_close_teardowns(),
                    );
                }
            });
        }
        let mut accepted: u64 = 0;
        let half_close = self.relay.half_close_duration();
        while let Some(incoming) = self.endpoint.accept().await {
            accepted += 1;
            if counters {
                log::info!(
                    "counters: accepted={accepted} open={} active_relays={} half_close_teardowns={}",
                    self.endpoint.open_connections(),
                    crate::proxy::active_relays(),
                    crate::proxy::half_close_teardowns(),
                );
            }
            let connector = self.connector.clone();
            let passwd = self.passwd.clone();
            let bandwidth = self.bandwidth;
            spawn(async move {
                match incoming.await {
                    Ok(conn) => {
                        trace_accept(&conn);
                        super::spawn_close_watcher(conn.clone(), "server");
                        let mut c = Connection::new(conn, connector, passwd, bandwidth)
                            .with_half_close_timeout(half_close);
                        if let Err(err) = c.accept().await {
                            // Accept only ends when the connection does; the
                            // close watcher logs the transport-level reason.
                            log::debug!("Quic connection error: {:?}", err);
                        }
                    }
                    Err(err) => {
                        log::info!("Connection error: {:?}", err);
                    }
                }
            });
        }
        Ok(())
    }
}

fn trace_accept(conn: &quinn::Connection) {
    log::trace!("Accept connection from remote: {:?}", conn.remote_address());
}
