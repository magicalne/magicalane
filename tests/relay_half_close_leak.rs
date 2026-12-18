//! Regression for #31: stuck half-closed TCP relays (`CLOSE-WAIT` and
//! `FIN-WAIT-2`) never unwound because `Proxy::poll` waited unboundedly
//! for BOTH directions to see EOF.
//!
//! Pins (full QUIC client <-> QUIC server <-> LocalConnector <-> TCP origin):
//!   1. Origin closes first (`CLOSE-WAIT` shape on server), client stays
//!      open and silent -> server tears down all relays after
//!      `half_close_timeout`, releasing origin sockets, QUIC streams and
//!      tasks (`active_relays() == 0`, Linux `/proc/self/fd` returns to
//!      baseline).
//!   2. Client half-closes first (`FIN-WAIT-2` shape on server), origin
//!      never closes -> server tears down all relays the same way.
//!   3. Healthy full-duplex relay stays completely silent for >2x
//!      `half_close_timeout` and then exchanges data in both directions
//!      without being killed.
//!
//! regression: https://github.com/magicalne/magicalane/issues/31

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use lib::{
    config::RelayTuning,
    connector::{Connector, LocalConnector, QuicConnector},
    proxy::{active_relays, half_close_teardowns},
    quic::{client::ClientActorHndler, server::Server as QuicServer},
    socks5::proto::Addr,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::Mutex,
};

#[cfg(target_os = "linux")]
fn fd_count() -> usize {
    std::fs::read_dir("/proc/self/fd")
        .map(|d| d.filter_map(|e| e.ok()).count())
        .unwrap_or(0)
}

#[tokio::test]
async fn quic_half_close_relays_reaped_and_healthy_idle_preserved() -> anyhow::Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();

    let tuning = RelayTuning {
        half_close_timeout: 1,
        keepalive_idle: 20,
        keepalive_interval: 5,
        keepalive_retries: 3,
    };
    const N: usize = 16;

    // --- Origin 1: CLOSE-WAIT shape (immediately SHUT_WR, count when peer closes back)
    let cw_listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let cw_addr = cw_listener.local_addr()?;
    let cw_peer_closed = Arc::new(AtomicUsize::new(0));
    let cw_peer_closed_bg = cw_peer_closed.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = cw_listener.accept().await {
            let counter = cw_peer_closed_bg.clone();
            tokio::spawn(async move {
                let _ = s.shutdown().await;
                let mut buf = [0u8; 16];
                // Blocks until the server closes its CLOSE-WAIT socket.
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                }
                counter.fetch_add(1, Ordering::Relaxed);
            });
        }
    });

    // --- Origin 2: FIN-WAIT-2 shape (accepts, reads request, NEVER closes)
    let fw_listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let fw_addr = fw_listener.local_addr()?;
    let fw_held = Arc::new(Mutex::new(Vec::new()));
    let fw_held_bg = fw_held.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = fw_listener.accept().await {
            let held = fw_held_bg.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
                // Intentionally hold `s` open forever so origin never sends FIN.
                held.lock().await.push(s);
            });
        }
    });

    // --- Origin 3: full-duplex echo (healthy idle survival check)
    let echo_listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let echo_addr = echo_listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut s, _)) = echo_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                loop {
                    let n = match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    if s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    // --- QUIC server + client with 1s half_close_timeout
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    let dir = std::env::temp_dir().join(format!("magicalane-reg31-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let cert_path = dir.join("server.pem");
    let key_path = dir.join("server.key");
    let ca_path = dir.join("ca.pem");
    std::fs::write(&cert_path, cert.cert.pem())?;
    std::fs::write(&key_path, cert.key_pair.serialize_pem())?;
    std::fs::write(&ca_path, cert.cert.pem())?;

    let local = LocalConnector::default().with_relay_tuning(tuning);
    let mut server = QuicServer::new(
        local,
        (key_path, cert_path),
        0,
        "test-password".into(),
        65536,
        None,
    )?
    .with_relay_tuning(tuning);
    let quic_port = server.local_addr()?.port();
    tokio::spawn(async move {
        let _ = server.run().await;
    });

    let quic_client = ClientActorHndler::new(
        "localhost".into(),
        quic_port,
        Some(ca_path),
        b"test-password".to_vec(),
        None,
    )
    .await?;
    let mut connector = QuicConnector::new(quic_client);

    // Warm up the shared QUIC connection so baseline fd count is steady.
    {
        let mut warm = connector.connect(Addr::SocketAddr(echo_addr)).await?;
        warm.write_all(b"ok").await?;
        let mut b = [0u8; 2];
        warm.read_exact(&mut b).await?;
        assert_eq!(&b, b"ok");
    }
    tokio::time::sleep(Duration::from_millis(100)).await;

    #[cfg(target_os = "linux")]
    let baseline_fds = fd_count();

    // ====================================================================
    // Phase A: N CLOSE-WAIT relays (origin sends FIN; client stays open)
    // ====================================================================
    let teardowns_before_a = half_close_teardowns();
    let mut client_cw_streams = Vec::with_capacity(N);
    for _ in 0..N {
        let mut s = connector.connect(Addr::SocketAddr(cw_addr)).await?;
        let mut b = [0u8; 4];
        assert_eq!(s.read(&mut b).await?, 0, "must observe origin EOF");
        client_cw_streams.push(s);
    }
    assert_eq!(active_relays(), N, "all N server relays initially active");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    while (active_relays() > 0 || cw_peer_closed.load(Ordering::Relaxed) < N)
        && tokio::time::Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        active_relays(),
        0,
        "CLOSE-WAIT server relays must unwind within half_close_timeout"
    );
    assert_eq!(
        cw_peer_closed.load(Ordering::Relaxed),
        N,
        "all N server outbound CLOSE-WAIT sockets must close"
    );
    assert!(
        half_close_teardowns() >= teardowns_before_a + N as u64,
        "half_close_teardowns counter must record all N CLOSE-WAIT teardowns"
    );
    drop(client_cw_streams);

    #[cfg(target_os = "linux")]
    {
        let after_a = fd_count();
        assert!(
            after_a <= baseline_fds + 2,
            "Phase A leaked fds: baseline={baseline_fds} after={after_a}"
        );
    }

    // ====================================================================
    // Phase B: N FIN-WAIT-2 relays (client half-closes; origin never closes)
    // ====================================================================
    let teardowns_before_b = half_close_teardowns();
    let mut client_fw_streams = Vec::with_capacity(N);
    for _ in 0..N {
        let mut s = connector.connect(Addr::SocketAddr(fw_addr)).await?;
        s.write_all(b"req").await?;
        s.shutdown().await?;
        client_fw_streams.push(s);
    }

    let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    while active_relays() > 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        active_relays(),
        0,
        "FIN-WAIT-2 server relays must unwind within half_close_timeout"
    );
    assert!(
        half_close_teardowns() >= teardowns_before_b + N as u64,
        "half_close_teardowns counter must record all N FIN-WAIT-2 teardowns"
    );
    // Dropping SendStream on the server sends QUIC FIN, so every waiting
    // client stream now observes clean EOF instead of hanging forever.
    for mut s in client_fw_streams {
        let mut b = [0u8; 4];
        let n = tokio::time::timeout(Duration::from_secs(2), s.read(&mut b)).await??;
        assert_eq!(n, 0);
    }
    // Release the origin-side held sockets so we can compare process-wide fds.
    fw_held.lock().await.clear();
    tokio::time::sleep(Duration::from_millis(100)).await;

    #[cfg(target_os = "linux")]
    {
        let after_b = fd_count();
        assert!(
            after_b <= baseline_fds + 2,
            "Phase B leaked fds: baseline={baseline_fds} after={after_b}"
        );
    }

    // ====================================================================
    // Phase C: Healthy full-duplex relay idle >2x half_close_timeout survives
    // ====================================================================
    let teardowns_before_c = half_close_teardowns();
    let mut healthy = connector.connect(Addr::SocketAddr(echo_addr)).await?;
    healthy.write_all(b"before").await?;
    let mut b1 = [0u8; 6];
    healthy.read_exact(&mut b1).await?;
    assert_eq!(&b1, b"before");

    // Stay completely silent for 2.2s (> 2x the 1s half_close_timeout).
    tokio::time::sleep(Duration::from_millis(2200)).await;

    healthy.write_all(b"after!").await?;
    let mut b2 = [0u8; 6];
    healthy.read_exact(&mut b2).await?;
    assert_eq!(&b2, b"after!");
    healthy.shutdown().await?;
    let mut eof = [0u8; 1];
    assert_eq!(healthy.read(&mut eof).await?, 0);
    assert_eq!(
        half_close_teardowns(),
        teardowns_before_c,
        "healthy full-duplex relay must not trigger forced teardown"
    );

    Ok(())
}
