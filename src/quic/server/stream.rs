use std::time::Duration;

use log::trace;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{
    connector::Connector,
    error::{Error, Result},
    proxy::{Proxy, RelayRole},
    socks5::proto::Addr,
};

/// Server-side relay handler: reads the target `Addr` frame (handling
/// split reads safely in a stack buffer), opens the remote connection,
/// writes the 1-byte status flag, then runs the bidirectional `Proxy`.
pub async fn handle_stream<IO, C>(
    mut io: IO,
    connector: &C,
    bandwidth: usize,
    half_close_timeout: Option<Duration>,
) -> Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    C: Connector,
{
    let mut buf = [0u8; 259];
    let mut filled = 0usize;
    let addr = loop {
        if let Some(len) = Addr::encoded_len(&buf[..filled])
            && filled >= len
        {
            break Addr::new(&buf[..filled])?;
        }
        if filled >= buf.len() {
            return Err(Error::from(crate::socks5::error::Error::InvalidAddress));
        }
        let n = io.read(&mut buf[filled..]).await?;
        trace!("Read addr: +{n} bytes");
        if n == 0 {
            return Err(Error::StreamClose);
        }
        filled += n;
    };

    trace!("read addr: {addr:?}");
    let remote = match connector.connect(addr).await {
        Ok(r) => {
            trace!("Open remote successfully.");
            Some(r)
        }
        Err(err) => {
            trace!("Open remote failed: {err:?}");
            None
        }
    };

    let flag = if remote.is_some() { 0u8 } else { 1u8 };
    io.write_all(&[flag]).await?;
    io.flush().await?;

    let Some(remote) = remote else {
        return Err(Error::OpenRemoteError);
    };

    std::pin::pin!(
        Proxy::new(io, remote, bandwidth)
            .with_half_close_timeout(half_close_timeout)
            .with_role(RelayRole::Server)
    )
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::socks5::proto::Addr;
    use std::io;
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, AsyncWrite, DuplexStream};

    struct ChunkedIo {
        chunks: Vec<Vec<u8>>,
        written: Arc<Mutex<Vec<u8>>>,
    }

    impl AsyncRead for ChunkedIo {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let me = &mut *self;
            match me.chunks.first_mut() {
                None => Poll::Ready(Ok(())),
                Some(chunk) => {
                    let n = chunk.len().min(buf.remaining());
                    buf.put_slice(&chunk[..n]);
                    chunk.drain(..n);
                    if chunk.is_empty() {
                        me.chunks.remove(0);
                    }
                    Poll::Ready(Ok(()))
                }
            }
        }
    }

    impl AsyncWrite for ChunkedIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.written.lock().unwrap().extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[derive(Clone)]
    struct MockConnector {
        seen: Arc<Mutex<Vec<Addr>>>,
    }

    impl Connector for MockConnector {
        type Connection = DuplexStream;
        async fn connect(&self, a: Addr) -> io::Result<DuplexStream> {
            self.seen.lock().unwrap().push(a);
            let (_tx, rx) = tokio::io::duplex(64);
            Ok(rx)
        }
    }

    #[tokio::test]
    async fn addr_frame_split_across_reads_still_connects() {
        let domain =
            "deepviz-nlb-prod-ap-southeast-1-f64fb66f5d07c49a.elb.ap-southeast-1.amazonaws.com";
        let mut frame = vec![3u8, domain.len() as u8];
        frame.extend_from_slice(domain.as_bytes());
        frame.extend_from_slice(&443u16.to_be_bytes());

        let mut chunks = vec![frame[..64].to_vec(), frame[64..].to_vec()];
        chunks.push(Vec::new());
        let written = Arc::new(Mutex::new(Vec::new()));
        let io = ChunkedIo {
            chunks,
            written: written.clone(),
        };
        let connector = MockConnector {
            seen: Arc::new(Mutex::new(Vec::new())),
        };
        handle_stream(io, &connector, 1 << 20, None)
            .await
            .expect("relay must succeed");

        let seen = connector.seen.lock().unwrap();
        match &seen[0] {
            Addr::DomainName(d, port) => {
                assert_eq!(d.as_slice(), domain.as_bytes());
                assert_eq!(*port, 443);
            }
            other => panic!("expected domain, got {:?}", other),
        }
        assert_eq!(written.lock().unwrap()[0], 0u8);
    }
}
