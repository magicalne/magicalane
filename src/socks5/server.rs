use std::{sync::Arc, time::Duration};

use log::{debug, info, trace};
use tokio::net::TcpListener;

use crate::{config::RelayTuning, connector::Connector};

use super::{Result, conn::handle_connection};

/// Max wait for the first byte before giving up on a mixed-port client.
const SNIFF_TIMEOUT: Duration = Duration::from_secs(10);

pub struct Server<C> {
    listener: TcpListener,
    connector: C,
    bandwidth: usize,
    /// user:pass entries; empty = no auth.
    users: Arc<[(String, String)]>,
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
        let host = bind.unwrap_or(if allow_lan { "0.0.0.0" } else { "127.0.0.1" });
        let socket_addr = (host, port);
        let listener = TcpListener::bind(&socket_addr).await?;
        info!(
            "Socks/HTTP server bind to {:?} (auth: {})",
            socket_addr,
            if users.is_empty() { "off" } else { "on" }
        );
        let users: Arc<[(String, String)]> = users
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

impl<C> Server<C>
where
    C: Connector + 'static,
{
    pub async fn run(&mut self) -> Result<()> {
        loop {
            let (stream, addr) = match self.listener.accept().await {
                Ok(v) => v,
                Err(err) => {
                    log::warn!("socks accept error: {err}; retrying in 250ms");
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    continue;
                }
            };
            trace!("Accept addr: {:?}", addr);
            let _ = stream.set_nodelay(true);
            let _ = crate::connector::apply_tcp_keepalive(&stream, &self.relay);
            let connector = self.connector.clone();
            let users = self.users.clone();
            let bandwidth = self.bandwidth;
            let half_close = self.relay.half_close_duration();
            tokio::spawn(async move {
                let mut first = [0u8; 1];
                let is_socks =
                    match tokio::time::timeout(SNIFF_TIMEOUT, stream.peek(&mut first)).await {
                        Ok(Ok(_)) => first[0] == 0x05,
                        _ => return,
                    };
                if !is_socks {
                    if let Err(err) = crate::httpin::handle_with_timeout(
                        stream, connector, users, bandwidth, half_close,
                    )
                    .await
                    {
                        debug!("HTTP connection error: {err:?}");
                    }
                    return;
                }
                if let Err(err) =
                    handle_connection(stream, &connector, &users, bandwidth, half_close).await
                {
                    debug!("Connection error: {err:?}");
                }
            });
        }
    }
}
