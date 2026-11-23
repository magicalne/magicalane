//! Regression: the mixed-port first-byte peek used to run inline in the
//! socks5 accept loop. A client that connected but sent nothing (browser
//! speculative pre-connect, bare TCP health probe) blocked `peek()` forever,
//! so the loop never accepted again and every later inbound timed out —
//! the LAN gateway lost its whole SOCKS5 lane this way. The accept loop
//! must keep serving while such a connection is held open.

use std::time::Duration;

use lib::{connector::LocalConnector, socks5::server::Server};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

/// TCP echo origin on loopback.
async fn echo_origin() -> anyhow::Result<std::net::SocketAddr> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    let n = match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    if stream.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    Ok(addr)
}

#[tokio::test]
async fn silent_client_does_not_wedge_accept_loop() -> anyhow::Result<()> {
    let echo_addr = echo_origin().await?;

    let mut server = Server::new(
        Some(0),
        None,
        false,
        vec![],
        LocalConnector::default(),
        65536,
    )
    .await?;
    let socks_addr = server.local_addr()?;
    tokio::spawn(async move {
        let _ = server.run().await;
    });

    // The wedging client: connects, sends nothing, stays connected.
    let silent = TcpStream::connect(socks_addr).await?;
    tokio::time::sleep(Duration::from_millis(300)).await;

    // A real SOCKS5 client behind it must still complete handshake +
    // CONNECT + echo (5s budget; the pre-fix loop stalled forever here).
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut client = TcpStream::connect(socks_addr).await?;

        client.write_all(&[0x05, 0x01, 0x00]).await?;
        let mut method = [0u8; 2];
        client.read_exact(&mut method).await?;
        assert_eq!(&method, &[0x05, 0x00], "greeting/method failed");

        let [p_hi, p_lo] = echo_addr.port().to_be_bytes();
        client
            .write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, p_hi, p_lo])
            .await?;
        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).await?;
        assert_eq!(reply[1], 0x00, "CONNECT failed: {:?}", reply[1]);

        client.write_all(b"ping").await?;
        let mut got = [0u8; 4];
        client.read_exact(&mut got).await?;
        assert_eq!(&got, b"ping", "echo through tunnel failed");
        Ok::<(), anyhow::Error>(())
    })
    .await??;

    drop(silent);
    Ok(())
}
