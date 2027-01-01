use std::{
    pin::Pin,
    task::{Context, Poll},
};

use log::trace;
use pin_project_lite::pin_project;
use quinn::{RecvStream, SendStream};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::{
    error::Result,
    io_util::{write_addr_frame, write_auth_frame},
    socks5::proto::Addr,
};

pin_project! {
    /// A bidirectional relay stream over a QUIC connection.
    pub struct QuicStream {
        #[pin]
        recv: RecvStream,
        #[pin]
        send: SendStream,
    }
}

impl QuicStream {
    pub fn new(recv: RecvStream, send: SendStream) -> Self {
        Self { recv, send }
    }
}

impl AsyncRead for QuicStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.project().recv.poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::result::Result<usize, std::io::Error>> {
        <SendStream as AsyncWrite>::poll_write(self.project().send, cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::result::Result<usize, std::io::Error>> {
        <SendStream as AsyncWrite>::poll_write_vectored(self.project().send, cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        <SendStream as AsyncWrite>::is_write_vectored(&self.send)
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::result::Result<(), std::io::Error>> {
        <SendStream as AsyncWrite>::poll_flush(self.project().send, cx)
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::result::Result<(), std::io::Error>> {
        <SendStream as AsyncWrite>::poll_shutdown(self.project().send, cx)
    }
}

/// Authenticate a fresh connection using its first bi-stream.
pub(crate) async fn authenticate(conn: &quinn::Connection, passwd: &[u8]) -> Result<()> {
    let (send, recv) = conn.open_bi().await?;
    let mut io = QuicStream::new(recv, send);
    write_auth_frame(&mut io, passwd).await?;
    trace!("password accepted");
    Ok(())
}

/// Open a relay stream to `addr` on an authenticated connection.
pub(crate) async fn open_relay_stream(conn: &quinn::Connection, addr: &Addr) -> Result<QuicStream> {
    let (send, recv) = conn.open_bi().await?;
    let mut io = QuicStream::new(recv, send);
    write_addr_frame(&mut io, addr).await?;
    trace!("relay accepted");
    Ok(io)
}
