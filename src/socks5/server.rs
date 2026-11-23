use crate::{config::RelayTuning, connector::Connector};

use super::{Result, conn::Connection};
use log::{debug, info, trace};
use std::time::Duration;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
};

/// Max wait for the first byte before giving up on a mixed-port client.
const SNIFF_TIMEOUT: Duration = Duration::from_secs(10);

pub struct Server<C> {
    listener: TcpListener,
    connector: C,
    bandwidth: usize,
    /// user:pass entries; empty = no auth.
    users: Vec<(String, String)>,
    relay: RelayTuning,
}

impl<C> Server<C> {
    /// `bind`: explicit address; None -> 127.0.0.1 unless allow_lan.
    pub async fn new(
        port: Option<u16>,
        bind: Option<&str>,
        allow_lan: bool,
        users: Vec<String>,
        connector: C,
        bandwidth: usize,
    ) -> Result<Self> {
        let port = port.unwrap_or(1080);
        let host = bind.map(|s| s.to_string()).unwrap_or_else(|| {
            if allow_lan {
                "0.0.0.0".into()
            } else {
                "127.0.0.1".into()
            }
        });
        let socket_addr = (host.as_str(), port);
        let listener = TcpListener::bind(&socket_addr).await?;
        info!(
            "Socks/HTTP server bind to {:?} (auth: {})",
            &socket_addr,
            if users.is_empty() { "off" } else { "on" }
        );
        let users = users
            .iter()
            .filter_map(|s| {
                let (u, p) = s.split_once(':')?;
                Some((u.to_string(), p.to_string()))
            })
            .collect();
        Ok(Self {
            listener,
            connector,
            bandwidth,
            users,
            relay: RelayTuning::default(),
        })
    }

    pub fn with_relay_tuning(mut self, relay: RelayTuning) -> Self {
        self.relay = relay;
        self
    }

    /// Bound address (port 0 in `new` picks an ephemeral one).
    pub fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        self.listener.local_addr()
    }
}
impl<IO, C> Server<C>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    C: Connector<Connection = IO> + Send + Clone + 'static,
{
    pub async fn run(&mut self) -> Result<()> {
        loop {
            // Transient accept errors (boot races, EMFILE, resource
            // exhaustion) must NOT kill the whole client: exiting here
            // takes down every inbound with it. Back off and retry.
            let (stream, addr) = match self.listener.accept().await {
                Ok(v) => v,
                Err(err) => {
                    log::warn!("socks accept error: {err}; retrying in 250ms");
                    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                    continue;
                }
            };
            trace!("Accept addr: {:?}", addr);
            let _ = crate::connector::apply_tcp_keepalive(&stream, &self.relay);
            let connector = self.connector.clone();
            let users = self.users.clone();
            let bandwidth = self.bandwidth;
            let half_close = self.relay.half_close_duration();
            // Mixed port: peek the first byte — 0x05 => SOCKS5,
            // anything else that looks like an HTTP method => HTTP proxy.
            // The peek MUST live in a spawned task: awaiting it inline lets
            // a silent client (browser speculative pre-connect, bare TCP
            // health probe) block the accept loop forever, wedging every
            // later inbound (regression: gateway .90 socks5 died this way).
            tokio::spawn(async move {
                let mut first = [0u8; 1];
                let is_socks =
                    match tokio::time::timeout(SNIFF_TIMEOUT, stream.peek(&mut first)).await {
                        Ok(Ok(_)) => first[0] == 0x05,
                        // Silent or failed client: nothing to sniff — drop it.
                        _ => return,
                    };
                if !is_socks {
                    let connection = crate::httpin::handle_with_timeout(
                        stream, connector, users, bandwidth, half_close,
                    );
                    if let Err(err) = connection.await {
                        debug!("HTTP connection error: {:?}", err);
                    }
                    return;
                }
                let connection = Connection::new(stream, connector, users, bandwidth)
                    .with_half_close_timeout(half_close);
                if let Err(err) = connection.await {
                    debug!("Connection error: {:?}", err);
                }
            });
        }
    }
}
