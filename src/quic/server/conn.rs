use std::{sync::Arc, time::Duration};

use log::trace;
use tokio::spawn;

use crate::{
    connector::Connector,
    error::{Error, Result},
    io_util::verify_auth_frame,
    quic::stream::QuicStream,
};

use super::stream::handle_stream;

pub struct Connection<C> {
    conn: quinn::Connection,
    connector: C,
    passwd: Arc<[u8]>,
    bandwidth: usize,
    half_close_timeout: Option<Duration>,
}

impl<C> Connection<C>
where
    C: Connector + 'static,
{
    pub fn new(conn: quinn::Connection, connector: C, passwd: Arc<[u8]>, bandwidth: usize) -> Self {
        Self {
            conn,
            connector,
            passwd,
            bandwidth,
            half_close_timeout: crate::config::RelayTuning::default().half_close_duration(),
        }
    }

    pub fn with_half_close_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.half_close_timeout = timeout;
        self
    }

    /// Handle one QUIC connection: the first bi-stream authenticates the
    /// password, then every accepted bi-stream becomes a relay.
    pub async fn accept(&self) -> Result<()> {
        match self.conn.accept_bi().await {
            Ok((send, recv)) => {
                let mut auth_io = QuicStream::new(recv, send);
                verify_auth_frame(&mut auth_io, &self.passwd).await?;
                trace!("Write passwd ack");
            }
            Err(_) => return Err(Error::StreamClose),
        }
        loop {
            match self.conn.accept_bi().await {
                Ok((send, recv)) => {
                    let connector = self.connector.clone();
                    let stream = QuicStream::new(recv, send);
                    let bandwidth = self.bandwidth;
                    let half_close = self.half_close_timeout;
                    spawn(async move {
                        if let Err(err) =
                            handle_stream(stream, &connector, bandwidth, half_close).await
                        {
                            trace!("Stream error: {err:?}");
                        }
                    });
                }
                Err(_) => return Ok(()),
            }
        }
    }
}
