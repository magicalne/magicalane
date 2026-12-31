//! Server-side connection dispatch: tunnels reach special in-band
//! destinations (magic hostnames) that must not be resolved and connected
//! like normal targets, but handled by built-in services:
//!
//!   magicalane-dns:53   -> DNS module upstream relay (src/dns)
//!   magicalane-udp:1    -> UDP datagram relay (src/udp; framed flows)
//!
//! Everything else goes to the underlying connector (LocalConnector).

use std::{io, net::SocketAddr, sync::Arc};

use crate::{
    connector::{Connector, LocalConnector},
    delegate_async_io,
    dns::DnsRelayStream,
    socks5::proto::Addr,
    udp::UdpFramedStream,
};

/// Connection types the server can relay to.
pub enum Remote {
    Tcp(tokio::net::TcpStream),
    Dns(DnsRelayStream),
    Udp(UdpFramedStream),
}

delegate_async_io!(
    pub enum Remote where {} { Tcp, Dns, Udp }
);

/// Wraps the local connector and intercepts magic destinations.
#[derive(Clone)]
pub struct DispatchConnector {
    local: LocalConnector,
    dns_upstreams: Arc<[SocketAddr]>,
}

impl Default for DispatchConnector {
    fn default() -> Self {
        Self {
            local: LocalConnector::default(),
            dns_upstreams: Arc::from([]),
        }
    }
}

impl DispatchConnector {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_resolver(resolver: Arc<crate::dns::resolve::Resolver>) -> Self {
        let upstreams: Arc<[SocketAddr]> = resolver.upstreams().into();
        Self {
            local: LocalConnector::new(resolver),
            dns_upstreams: upstreams,
        }
    }

    pub fn with_relay_tuning(mut self, relay: crate::config::RelayTuning) -> Self {
        self.local = self.local.with_relay_tuning(relay);
        self
    }
}

impl Connector for DispatchConnector {
    type Connection = Remote;

    async fn connect(&self, a: Addr) -> io::Result<Self::Connection> {
        match a {
            Addr::DomainName(ref host, _) if host.as_slice() == crate::dns::DNS_MAGIC_HOST => Ok(
                Remote::Dns(DnsRelayStream::new(self.dns_upstreams.to_vec())),
            ),
            Addr::DomainName(ref host, _) if host.as_slice() == crate::udp::UDP_MAGIC_HOST => {
                Ok(Remote::Udp(UdpFramedStream::new()))
            }
            _ => self.local.connect(a).await.map(Remote::Tcp),
        }
    }
}
