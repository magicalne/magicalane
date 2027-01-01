use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::{Arc, Mutex as StdMutex},
    time::Duration,
};

use kcp::KCP_OVERHEAD;
use log::{debug, info, trace};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::{net::UdpSocket, spawn, sync::mpsc};

use crate::{
    config::{KcpTuning, RelayTuning},
    connector::Connector,
    error::{Error, Result},
    io_util::{MaybeTls, verify_auth_frame},
    load_private_cert, load_private_key,
    quic::server::stream::handle_stream,
};

use super::{
    ALPN_KCP,
    session::{self, KcpStream},
};

type Route = Arc<StdMutex<HashMap<u32, mpsc::Sender<(SocketAddr, Vec<u8>)>>>>;
type SessionIo = MaybeTls<KcpStream, tokio_rustls::server::TlsStream<KcpStream>>;

pub struct Server<C> {
    connector: C,
    tls: Option<tokio_rustls::TlsAcceptor>,
    passwd: Arc<[u8]>,
    bandwidth: usize,
    socket: Arc<UdpSocket>,
    routes: Route,
    tuning: KcpTuning,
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
        tuning: Option<KcpTuning>,
    ) -> Result<Self> {
        let acceptor = if tls {
            let (key, cert) = key_cert;
            info!("kcp tls key: {:?}, cert: {:?}", key, cert);
            let key = load_private_key(key.as_path())?;
            let chain = load_private_cert(cert.as_path())?;
            let mut cfg = crate::tls_server_config_builder()
                .with_no_client_auth()
                .with_single_cert(chain, key)?;
            cfg.alpn_protocols = ALPN_KCP.iter().map(|p| p.to_vec()).collect();
            Some(tokio_rustls::TlsAcceptor::from(Arc::new(cfg)))
        } else {
            None
        };
        let addr = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), port);
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        info!("KCP server bind: {:?}", addr);
        socket.bind(&addr.into())?;
        socket.set_nonblocking(true)?;
        let socket = Arc::new(UdpSocket::from_std(socket.into())?);
        Ok(Self {
            connector,
            tls: acceptor,
            passwd: Arc::from(passwd.into_bytes()),
            bandwidth,
            socket,
            routes: Arc::new(StdMutex::new(HashMap::new())),
            tuning: tuning.unwrap_or_default(),
            relay: RelayTuning::default(),
        })
    }

    pub fn with_relay_tuning(mut self, relay: RelayTuning) -> Self {
        self.relay = relay;
        self
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }
}

impl<C> Server<C>
where
    C: Connector + 'static,
{
    pub async fn run(&mut self) -> Result<()> {
        let socket = self.socket.clone();
        let routes = self.routes.clone();
        let acceptor = self.tls.clone();
        let connector = self.connector.clone();
        let passwd = self.passwd.clone();
        let bandwidth = self.bandwidth;
        let self_tuning = self.tuning.clone();
        let half_close = self.relay.half_close_duration();

        spawn(async move {
            let mut buf = vec![0u8; 65536];
            loop {
                match socket.recv_from(&mut buf).await {
                    Ok((n, from)) => {
                        if n < KCP_OVERHEAD {
                            continue;
                        }
                        let conv = kcp::get_conv(&buf[..n]);
                        let sender = routes.lock().unwrap().get(&conv).cloned();
                        match sender {
                            Some(tx) => {
                                if tx.try_send((from, buf[..n].to_vec())).is_err() {
                                    routes.lock().unwrap().remove(&conv);
                                }
                            }
                            None => {
                                let (tx, rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(256);
                                // Deliver the triggering packet immediately instead of dropping it
                                // and forcing an RTO retransmit on every new KCP session.
                                let _ = tx.try_send((from, buf[..n].to_vec()));
                                routes.lock().unwrap().insert(conv, tx);
                                let shared = Arc::new(session::Shared::new(conv, &self_tuning));
                                let stream = KcpStream::new(shared.clone());
                                let sock = socket.clone();
                                let rts = routes.clone();
                                spawn(session::drive_session(shared, sock, from, rx, move || {
                                    rts.lock().unwrap().remove(&conv);
                                }));
                                let acc = acceptor.clone();
                                let con = connector.clone();
                                let pw = passwd.clone();
                                spawn(handle_session(stream, acc, con, pw, bandwidth, half_close));
                            }
                        }
                    }
                    Err(err) => {
                        debug!("kcp listener recv error: {err:?}");
                    }
                }
            }
        });
        std::future::pending::<()>().await;
        Ok(())
    }
}

async fn handle_session<C>(
    stream: KcpStream,
    acceptor: Option<tokio_rustls::TlsAcceptor>,
    connector: C,
    passwd: Arc<[u8]>,
    bandwidth: usize,
    half_close: Option<Duration>,
) where
    C: Connector + 'static,
{
    let mut io = match acceptor {
        Some(acceptor) => match acceptor.accept(stream).await {
            Ok(tls) => SessionIo::Tls(Box::new(tls)),
            Err(err) => {
                trace!("kcp tls accept error: {err:?}");
                return;
            }
        },
        None => SessionIo::Plain(stream),
    };
    match verify_auth_frame(&mut io, &passwd).await {
        Ok(()) => trace!("kcp password accepted"),
        Err(Error::WrongPassword) => {
            debug!("kcp wrong password");
            return;
        }
        Err(err) => {
            trace!("kcp auth error: {err:?}");
            return;
        }
    }
    if let Err(err) = handle_stream(io, &connector, bandwidth, half_close).await {
        trace!("kcp relay error: {err:?}");
    }
}
