//! magabench - transport benchmark tool for magicalane.
//!
//! Two modes:
//!   magabench echo --listen 0.0.0.0:9807
//!       Framed TCP server used as the benchmark origin (runs in its own
//!       container on the test network).
//!   magabench run --socks 127.0.0.1:1080 --target bench:9807
//!       Drives the full client stack (socks5 -> transport -> server ->
//!       echo) and reports latency / throughput / concurrency metrics.
//!
//! Frame format (both directions):
//!   [u32 BE len][payload]      len >= 1, payload[0] = command byte
//! Commands:
//!   0x01 PING  [junk]          -> echoed verbatim (RTT measurement)
//!   0x02 BENCH [u32 BE total]  -> server streams `total` payload bytes
//!                                 back in DATA frames (download)
//!   0x03 DATA  [junk]          (server -> client only)
//!   0x04 SINK  [u32 BE total][junk...] -> client streams `total` junk
//!                                 bytes in the same frame; server ACKs
//!   0x05 ACK   [u32 BE got]    (server -> client, end of SINK)

use std::{
    io,
    sync::Arc,
    time::{Duration, Instant},
};

use rand::{Rng, thread_rng};
use structopt::StructOpt;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Barrier,
};

const CHUNK: usize = 64 * 1024;

/// A closed port on loopback: targets that must fail server-side
/// connect (error-path teardown churn).
const UNREACHABLE_TARGET: &str = "127.0.0.1:1";

#[derive(StructOpt)]
#[structopt(name = "magabench", about = "magicalane transport benchmark")]
enum Cmd {
    /// Benchmark origin: framed echo/bench server.
    Echo {
        #[structopt(long, default_value = "0.0.0.0:9807")]
        listen: String,
    },
    /// Multi-protocol test service: minimal HTTP + framed TCP echo + UDP echo.
    /// Deployed on a backend-only network: if you can talk to it, your
    /// traffic went through the tunnel.
    Serve {
        /// HTTP listen port (0 = off).
        #[structopt(long, default_value = "8080")]
        http: u16,
        /// Framed TCP echo port (0 = off).
        #[structopt(long, default_value = "9001")]
        tcp: u16,
        /// UDP echo port (0 = off).
        #[structopt(long, default_value = "9002")]
        udp: u16,
    },
    /// Churn driver: open fresh proxied connections, do one tiny
    /// request, drop; repeat. Samples a target pid's RSS / fd / thread
    /// count per batch. Memory-leak repro harness for the server
    /// binary (issue #29).
    Churn {
        #[structopt(long, default_value = "127.0.0.1:1080")]
        socks: String,
        #[structopt(long, default_value = "127.0.0.1:9807")]
        target: String,
        /// Batches (one RSS sample after each).
        #[structopt(long, default_value = "10")]
        batches: usize,
        /// socks5 connections per batch.
        #[structopt(long, default_value = "500")]
        batch_size: usize,
        /// Parallel in-flight connections (1 = serial).
        #[structopt(long, default_value = "1")]
        concurrency: usize,
        #[structopt(long, default_value = "64")]
        ping_bytes: usize,
        /// Seconds to let teardown settle before sampling.
        #[structopt(long = "settle", default_value = "2")]
        settle_secs: u64,
        /// Server pid to sample (RSS / fd / threads) after each batch.
        #[structopt(long)]
        sample_pid: Option<u32>,
        /// Fraction of iterations dropped right after CONNECT succeeds
        /// (abandoned-relay teardown churn), 0.0-1.0.
        #[structopt(long = "abandon", default_value = "0.0")]
        abandon_rate: f64,
        /// Fraction of iterations aimed at a closed port (server-side
        /// open-remote failure churn), 0.0-1.0.
        #[structopt(long = "unreachable", default_value = "0.0")]
        unreachable_rate: f64,
        /// Target is the server-side UDP magic relay (magicalane-udp):
        /// each iteration writes a valid [dst][datagram] frame pair
        /// instead of a framed ping (exercises UdpFramedStream churn).
        #[structopt(long)]
        udp_magic: bool,
        /// Target is the server-side DNS magic relay (magicalane-dns):
        /// each iteration writes one raw DNS query and reads the reply.
        #[structopt(long)]
        dns_magic: bool,
        #[structopt(long)]
        pairs: bool,
    },
    /// Drive the benchmark through the socks5 client.
    Run {
        #[structopt(long, default_value = "127.0.0.1:1080")]
        socks: String,
        /// SOCKS5 CONNECT target (domain:port, resolved remotely).
        #[structopt(long, default_value = "bench:9807")]
        target: String,
        /// Print machine-readable key=value lines instead of a report.
        #[structopt(long)]
        pairs: bool,
        #[structopt(long, default_value = "50")]
        pings: usize,
        #[structopt(long, default_value = "20")]
        connects: usize,
        #[structopt(long, default_value = "16")]
        conc_conns: usize,
        #[structopt(long, default_value = "20")]
        conc_pings: usize,
        /// Download bytes (64 MiB).
        #[structopt(long, default_value = "67108864")]
        dl_bytes: usize,
        /// Upload bytes (32 MiB).
        #[structopt(long, default_value = "33554432")]
        ul_bytes: usize,
        /// Parallel download connections for the aggregate metric.
        #[structopt(long, default_value = "4")]
        dl_par: usize,
        /// Measure foreground RTT while a saturating download runs
        /// (bufferbloat / usability test).
        #[structopt(long)]
        under_load: bool,
        /// Download bytes per saturator chunk in under-load mode.
        #[structopt(long, default_value = "8388608")]
        load_chunk: usize,
    },
}

fn main() -> anyhow::Result<()> {
    let cmd = Cmd::from_args();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(async move {
        match cmd {
            Cmd::Echo { listen } => echo_server(&listen).await,
            Cmd::Serve { http, tcp, udp } => serve(http, tcp, udp).await,
            Cmd::Churn {
                socks,
                target,
                batches,
                batch_size,
                concurrency,
                ping_bytes,
                settle_secs,
                sample_pid,
                abandon_rate,
                unreachable_rate,
                udp_magic,
                dns_magic,
                pairs,
            } => {
                churn(
                    &socks,
                    &target,
                    batches,
                    batch_size,
                    concurrency,
                    ping_bytes,
                    settle_secs,
                    sample_pid,
                    abandon_rate,
                    unreachable_rate,
                    udp_magic,
                    dns_magic,
                    pairs,
                )
                .await
            }
            Cmd::Run {
                socks,
                target,
                pairs,
                pings,
                connects,
                conc_conns,
                conc_pings,
                dl_bytes,
                ul_bytes,
                dl_par,
                under_load,
                load_chunk,
            } => {
                run_bench(
                    &socks, &target, pairs, pings, connects, conc_conns, conc_pings, dl_bytes,
                    ul_bytes, dl_par, under_load, load_chunk,
                )
                .await
            }
        }
    })
}

// ---------------------------------------------------------------- echo server

async fn echo_server(listen: &str) -> anyhow::Result<()> {
    let listener = TcpListener::bind(listen).await?;
    eprintln!("magabench echo listening on {}", listener.local_addr()?);
    loop {
        let (stream, _) = listener.accept().await?;
        let stream = stream;
        stream.set_nodelay(true).ok();
        tokio::spawn(async move {
            if let Err(err) = handle_echo(stream).await {
                eprintln!("echo conn error: {err}");
            }
        });
    }
}

async fn handle_echo(mut stream: TcpStream) -> io::Result<()> {
    loop {
        let payload = read_frame(&mut stream).await?;
        let cmd = payload[0];
        match cmd {
            0x01 => write_frame(&mut stream, &payload).await?,
            0x02 => {
                let total = be32(&payload[1..5]) as usize;
                let junk = vec![0x41u8; CHUNK];
                let mut sent = 0;
                while sent < total {
                    let data = (CHUNK - 1).min(total - sent);
                    let plen = data + 1; // cmd byte + data bytes
                    stream.write_all(&(plen as u32).to_be_bytes()).await?;
                    stream.write_all(&[0x03u8]).await?;
                    stream.write_all(&junk[..data]).await?;
                    sent += data;
                }
                stream.flush().await?;
            }
            0x04 => {
                // payload = [0x04][u32 total][junk...] - consume junk, ACK.
                let total = be32(&payload[1..5]) as usize;
                let _ = total; // payload already read into memory by read_frame
                let ack = {
                    let mut f = vec![0x05u8];
                    f.extend_from_slice(&(total as u32).to_be_bytes());
                    f
                };
                write_frame(&mut stream, &ack).await?;
            }
            _ => {}
        }
    }
}

// ---------------------------------------------------------------- frames

async fn read_frame(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    let len = be32(&hdr) as usize;
    if len == 0 || len > (64 << 20) + 8 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad frame len"));
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await?;
    Ok(payload)
}

async fn write_frame(stream: &mut TcpStream, payload: &[u8]) -> io::Result<()> {
    stream
        .write_all(&(payload.len() as u32).to_be_bytes())
        .await?;
    stream.write_all(payload).await?;
    stream.flush().await
}

fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

// ---------------------------------------------------------------- test service

fn identity() -> String {
    std::fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string())
}

async fn serve(http: u16, tcp: u16, udp: u16) -> anyhow::Result<()> {
    let id = identity();
    if http != 0 {
        let listener = TcpListener::bind(("0.0.0.0", http)).await?;
        eprintln!("magabench serve: http on {}", listener.local_addr()?);
        tokio::spawn(async move {
            loop {
                let Ok((s, _)) = listener.accept().await else {
                    continue;
                };
                s.set_nodelay(true).ok();
                tokio::spawn(async move {
                    if let Err(err) = handle_http(s).await {
                        eprintln!("http conn error: {err}");
                    }
                });
            }
        });
    }
    if tcp != 0 {
        let listener = TcpListener::bind(("0.0.0.0", tcp)).await?;
        eprintln!(
            "magabench serve: framed tcp echo on {}",
            listener.local_addr()?
        );
        tokio::spawn(async move {
            loop {
                let Ok((s, _)) = listener.accept().await else {
                    continue;
                };
                s.set_nodelay(true).ok();
                tokio::spawn(async move {
                    if let Err(err) = handle_echo(s).await {
                        eprintln!("tcp conn error: {err}");
                    }
                });
            }
        });
    }
    if udp != 0 {
        let sock = tokio::net::UdpSocket::bind(("0.0.0.0", udp)).await?;
        eprintln!("magabench serve: udp echo on {}", sock.local_addr()?);
        let id = id.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            loop {
                let Ok((n, from)) = sock.recv_from(&mut buf).await else {
                    continue;
                };
                let reply: Vec<u8> = if &buf[..n] == b"MGL-ID?" {
                    format!("{id} udp").into_bytes()
                } else {
                    buf[..n].to_vec()
                };
                let _ = sock.send_to(&reply, from).await;
            }
        });
    }
    futures::future::pending::<()>().await;
    #[allow(unreachable_code)]
    Ok(())
}

/// Minimal HTTP/1.1 responder:
///   GET  /id    -> instance identity (egress assertions)
///   ANY  /echo  -> echoes the request body (dup/corruption detection)
///   GET  /hello -> fixed string
///   GET  /peer  -> the CONNECTED PEER's ip (multi-server tests: the
///                  relaying server's address identifies the tunnel used)
async fn handle_http(mut s: TcpStream) -> io::Result<()> {
    let peer_ip = s
        .peer_addr()
        .map(|a| a.ip().to_string())
        .unwrap_or_else(|_| "unknown".into());
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    // read until end of headers
    let header_end = loop {
        let n = s.read(&mut chunk).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "eof in headers",
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 16 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "headers too large",
            ));
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or_default().to_string();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("").to_string();
    let mut content_length = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().unwrap_or(0);
            }
        }
    }
    // read body
    let mut body = buf[header_end..].to_vec();
    while body.len() < content_length {
        let n = s.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);

    let id = identity();
    let (path_only, query) = path.split_once('?').unwrap_or((&path, ""));
    let (status, ctype, out) = match path_only {
        "/id" => ("200 OK", "text/plain", format!("{id} http\n").into_bytes()),
        "/peer" => ("200 OK", "text/plain", format!("{peer_ip}\n").into_bytes()),
        "/echo" => ("200 OK", "application/octet-stream", body),
        // LLM-prefill stand-in: consume the whole request body, stay
        // silent for `delay` seconds, then answer. Pins the tunnel's
        // behaviour when nothing flows for longer than a stock idle
        // timeout while a tunneled request is still in flight.
        "/slow" => {
            let delay: u64 = query
                .split('&')
                .find_map(|kv| kv.strip_prefix("delay="))
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            tokio::time::sleep(Duration::from_secs(delay)).await;
            (
                "200 OK",
                "text/plain",
                format!("{} bytes after {delay}s\n", body.len()).into_bytes(),
            )
        }
        "/hello" => (
            "200 OK",
            "text/plain",
            b"magicalane-test-service\n".to_vec(),
        ),
        _ => ("404 Not Found", "text/plain", b"not found\n".to_vec()),
    };
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        out.len()
    );
    let _ = method;
    s.write_all(resp.as_bytes()).await?;
    s.write_all(&out).await?;
    Ok(())
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

// ---------------------------------------------------------------- bench client

async fn socks_connect(socks: &str, target: &str) -> io::Result<TcpStream> {
    let mut s = TcpStream::connect(socks).await?;
    s.set_nodelay(true).ok();
    s.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut b = [0u8; 2];
    s.read_exact(&mut b).await?;
    if b != [0x05, 0x00] {
        return Err(io::Error::other("socks5 hello refused"));
    }
    let (host, port) = match target.rsplit_once(':') {
        Some((h, p)) => (
            h.to_string(),
            p.parse::<u16>()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad port"))?,
        ),
        None => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "target must be host:port",
            ));
        }
    };
    if host.is_empty() || host.len() > 255 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "bad host"));
    }
    let mut req = Vec::with_capacity(7 + host.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, host.len() as u8]);
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).await?;
    let mut hdr = [0u8; 4];
    s.read_exact(&mut hdr).await?;
    if hdr[1] != 0 {
        return Err(io::Error::other(format!(
            "socks5 connect failed: {}",
            hdr[1]
        )));
    }
    let skip = match hdr[3] {
        0x01 => 4 + 2,
        0x03 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).await?;
            l[0] as usize + 2
        }
        0x04 => 16 + 2,
        other => return Err(io::Error::other(format!("bad atyp {other}"))),
    };
    let mut rest = vec![0u8; skip];
    s.read_exact(&mut rest).await?;
    Ok(s)
}

async fn ping_rtt(
    stream: &mut TcpStream,
    size: usize,
    scratch: &mut Vec<u8>,
) -> io::Result<Duration> {
    scratch.resize(size, 0);
    rand::thread_rng().fill(scratch.as_mut_slice());
    scratch[0] = 0x01;
    let start = Instant::now();
    write_frame(stream, scratch).await?;
    let echoed = read_frame(stream).await?;
    let dt = start.elapsed();
    if echoed.len() != size {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "echo size mismatch",
        ));
    }
    Ok(dt)
}

#[allow(clippy::too_many_arguments)]
async fn run_bench(
    socks: &str,
    target: &str,
    pairs: bool,
    pings: usize,
    connects: usize,
    conc_conns: usize,
    conc_pings: usize,
    dl_bytes: usize,
    ul_bytes: usize,
    dl_par: usize,
    under_load: bool,
    load_chunk: usize,
) -> anyhow::Result<()> {
    let mut metrics: Vec<(String, f64)> = Vec::new();
    let mut put = |k: &str, v: f64| metrics.push((k.to_string(), v));

    // -- warmup + one shared connection for latency/throughput
    let mut s = socks_connect(socks, target).await?;

    // 1) connect time (fresh proxied connection, incl. any session setup)
    let mut times = Vec::new();
    for _ in 0..connects {
        let t = Instant::now();
        let c = socks_connect(socks, target).await?;
        let dt = t.elapsed();
        drop(c);
        times.push(dt.as_secs_f64() * 1e3);
    }
    put("connect_p50_ms", pct(&times, 0.50));
    put("connect_p95_ms", pct(&times, 0.95));

    eprintln!("[phase] rtt");
    // 2) RTT per payload size
    let mut scratch = Vec::new();
    for &size in &[64usize, 1024, 16384] {
        // warmup
        for _ in 0..3 {
            ping_rtt(&mut s, size, &mut scratch).await?;
        }
        let mut rtts = Vec::with_capacity(pings);
        for _ in 0..pings {
            rtts.push(ping_rtt(&mut s, size, &mut scratch).await?.as_secs_f64() * 1e3);
        }
        put(&format!("rtt{size}_p50_ms"), pct(&rtts, 0.50));
        put(&format!("rtt{size}_p95_ms"), pct(&rtts, 0.95));
        put(&format!("rtt{size}_p99_ms"), pct(&rtts, 0.99));
    }

    eprintln!("[phase] download");
    // 3) download throughput: BENCH total -> read DATA frames
    {
        let mut req = vec![0x02u8];
        req.extend_from_slice(&(dl_bytes as u32).to_be_bytes());
        write_frame(&mut s, &req).await?;
        let t = Instant::now();
        let mut got = 0usize;
        while got < dl_bytes {
            let f = read_frame(&mut s).await?;
            got += f.len() - 1;
        }
        let dt = t.elapsed();
        put("dl_mbps", dl_bytes as f64 / 1e6 / dt.as_secs_f64());
    }

    eprintln!("[phase] upload");
    // 3b) parallel download: dl_par connections share the transfer
    if dl_par > 1 {
        let per = dl_bytes / dl_par;
        let mut handles = Vec::new();
        let barrier = Arc::new(Barrier::new(dl_par));
        for _ in 0..dl_par {
            let socks = socks.to_string();
            let target = target.to_string();
            let barrier = barrier.clone();
            handles.push(tokio::spawn(async move {
                let mut c = socks_connect(&socks, &target).await?;
                let mut req = vec![0x02u8];
                req.extend_from_slice(&(per as u32).to_be_bytes());
                write_frame(&mut c, &req).await?;
                barrier.wait().await;
                let mut got = 0usize;
                while got < per {
                    let f = read_frame(&mut c).await?;
                    got += f.len() - 1;
                }
                Ok::<_, anyhow::Error>(())
            }));
        }
        let t = Instant::now();
        for h in handles {
            h.await??;
        }
        let dt = t.elapsed();
        put(
            &format!("dl{dl_par}par_mbps"),
            dl_bytes as f64 / 1e6 / dt.as_secs_f64(),
        );
    }

    // 4) upload throughput: SINK total + junk in one frame, wait for ACK
    {
        let mut head = vec![0x04u8];
        head.extend_from_slice(&(ul_bytes as u32).to_be_bytes());
        // frame payload = cmd + total + junk(ul_bytes)
        let plen: u32 = 1 + 4 + ul_bytes as u32;
        s.write_all(&plen.to_be_bytes()).await?;
        s.write_all(&head).await?;
        let junk = vec![0x42u8; CHUNK];
        let t = Instant::now();
        let mut sent = 0usize;
        while sent < ul_bytes {
            let n = junk.len().min(ul_bytes - sent);
            s.write_all(&junk[..n]).await?;
            sent += n;
        }
        s.flush().await?;
        let ack = read_frame(&mut s).await?;
        let dt = t.elapsed();
        if ack[0] != 0x05 {
            return Err(anyhow::anyhow!("bad ack"));
        }
        put("ul_mbps", ul_bytes as f64 / 1e6 / dt.as_secs_f64());
    }
    drop(s);

    eprintln!("[phase] concurrency");
    // 5) concurrency: conc_conns parallel proxied connections x conc_pings
    let barrier = Arc::new(Barrier::new(conc_conns));
    let mut handles = Vec::new();
    for _ in 0..conc_conns {
        let socks = socks.to_string();
        let target = target.to_string();
        let barrier = barrier.clone();
        handles.push(tokio::spawn(async move {
            let mut c = socks_connect(&socks, &target).await?;
            let mut scratch = vec![0u8; 64];
            scratch[0] = 0x01;
            barrier.wait().await;
            let mut rtts = Vec::with_capacity(conc_pings);
            for _ in 0..conc_pings {
                rtts.push(ping_rtt(&mut c, 64, &mut scratch).await?.as_secs_f64() * 1e3);
            }
            Ok::<_, anyhow::Error>(rtts)
        }));
    }
    let start = Instant::now();
    let mut all_rtts = Vec::new();
    for h in handles {
        all_rtts.extend(h.await??);
    }
    let wall = start.elapsed().as_secs_f64();
    let total_reqs = (conc_conns * conc_pings) as f64;
    put("conc_rps", total_reqs / wall);
    put("conc_p50_ms", pct(&all_rtts, 0.50));
    put("conc_p95_ms", pct(&all_rtts, 0.95));

    // 6) under load: saturating background download while measuring
    //    foreground RTT - the "is it usable while downloading" metric.
    if under_load {
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let bytes = Arc::new(std::sync::atomic::AtomicU64::new(0));
        {
            let socks = socks.to_string();
            let target = target.to_string();
            let stop = stop.clone();
            let bytes = bytes.clone();
            tokio::spawn(async move {
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    if let Ok(mut c) = socks_connect(&socks, &target).await {
                        let mut req = vec![0x02u8];
                        req.extend_from_slice(&(load_chunk as u32).to_be_bytes());
                        if write_frame(&mut c, &req).await.is_ok() {
                            let mut got = 0usize;
                            while got < load_chunk {
                                match read_frame(&mut c).await {
                                    Ok(f) => {
                                        got += f.len() - 1;
                                        // count as data arrives so the
                                        // measurement window sees progress
                                        bytes.fetch_add(
                                            (f.len() - 1) as u64,
                                            std::sync::atomic::Ordering::Relaxed,
                                        );
                                    }
                                    Err(_) => break,
                                }
                                if stop.load(std::sync::atomic::Ordering::Relaxed) {
                                    break;
                                }
                            }
                            if got >= load_chunk {
                                continue; // chunk completed, go again
                            }
                        }
                    }
                    // back off before retrying a failed chunk
                    tokio::time::sleep(Duration::from_millis(300)).await;
                }
            });
        }
        tokio::time::sleep(Duration::from_secs(6)).await; // let it ramp up (WAN handshake + fill)
        let mut s2 = socks_connect(socks, target).await?;
        let mut scratch = Vec::new();
        let t0 = Instant::now();
        let b0 = bytes.load(std::sync::atomic::Ordering::Relaxed);
        let mut rtts = Vec::with_capacity(pings);
        for _ in 0..pings {
            match ping_rtt(&mut s2, 64, &mut scratch).await {
                Ok(dt) => rtts.push(dt.as_secs_f64() * 1e3),
                Err(_) => {
                    // reconnect on failure (loss can kill a foreground stream)
                    match socks_connect(socks, target).await {
                        Ok(c) => s2 = c,
                        Err(_) => break,
                    }
                }
            }
        }
        let window = t0.elapsed().as_secs_f64();
        let got = bytes.load(std::sync::atomic::Ordering::Relaxed) - b0;
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        put("loaded_rtt64_p50_ms", pct(&rtts, 0.50));
        put("loaded_rtt64_p95_ms", pct(&rtts, 0.95));
        put("loaded_rtt64_p99_ms", pct(&rtts, 0.99));
        put("load_dl_mbps", got as f64 / 1e6 / window);
    }

    // -- output
    if pairs {
        for (k, v) in &metrics {
            println!("{k}={v:.3}");
        }
    } else {
        println!("{:<22} {:>12}", "metric", "value");
        for (k, v) in &metrics {
            println!("{:<22} {:>12.3}", k, v);
        }
    }
    Ok(())
}

fn pct(v: &[f64], p: f64) -> f64 {
    let mut s = v.to_vec();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let idx = ((s.len() as f64 - 1.0) * p).round() as usize;
    s[idx.min(s.len() - 1)]
}

// ---------------------------------------------------------------- churn

/// One /proc sample of the measured process.
#[derive(Clone, Copy, Default)]
struct ProcSample {
    rss_kb: f64,
    fd: usize,
    threads: usize,
}

fn sample_proc(pid: u32) -> Option<ProcSample> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let mut rss_kb = None;
    let mut threads = None;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            rss_kb = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<f64>().ok());
        } else if let Some(rest) = line.strip_prefix("Threads:") {
            threads = rest.trim().parse::<usize>().ok();
        }
    }
    let fd = std::fs::read_dir(format!("/proc/{pid}/fd"))
        .map(|d| d.filter_map(|e| e.ok()).count())
        .unwrap_or(0);
    Some(ProcSample {
        rss_kb: rss_kb?,
        fd,
        threads: threads?,
    })
}

/// One churn iteration: socks5 CONNECT (+ optional ping) and drop.
/// Returns true when the iteration completed without driver-side error.
#[allow(clippy::too_many_arguments)]
async fn churn_one(
    socks: &str,
    target: &str,
    ping_bytes: usize,
    abandon: bool,
    udp_magic: bool,
    dns_magic: bool,
) -> bool {
    let conn = socks_connect(socks, target).await;
    let mut s = match conn {
        Ok(s) => s,
        Err(_) => return false,
    };
    if udp_magic {
        // Wire format of the server-side UDP relay (src/udp/mod.rs):
        // [u16 dst-len]["ip:port"][u16 dg-len][datagram], then replies.
        // TEST-NET-3 unicast (never routable; the relay just times out).
        const DST: &[u8] = b"198.180.14.3:53";
        let mut hello = Vec::with_capacity(2 + DST.len() + 2 + 4);
        hello.extend_from_slice(&(DST.len() as u16).to_be_bytes());
        hello.extend_from_slice(DST);
        hello.extend_from_slice(&(4u16).to_be_bytes());
        hello.extend_from_slice(b"MGL!");
        let ok = s.write_all(&hello).await.is_ok();
        let _ = s.flush().await;
        return ok;
    }
    if dns_magic {
        // One raw DNS A query for churn.invalid (id 0x1234).
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in ["churn", "invalid"] {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&1u16.to_be_bytes());
        q.extend_from_slice(&1u16.to_be_bytes());
        if s.write_all(&q).await.is_err() {
            return false;
        }
        let _ = s.flush().await;
        let mut resp = [0u8; 512];
        return matches!(tokio::time::timeout(
            Duration::from_secs(5),
            s.read(&mut resp)
        ).await, Ok(Ok(n)) if n > 0);
    }
    if abandon {
        return true; // drop right after CONNECT succeeds
    }
    let mut scratch = vec![0u8; ping_bytes];
    thread_rng().fill(scratch.as_mut_slice());
    scratch[0] = 0x01;
    let ok = matches!(write_frame(&mut s, &scratch).await, Ok(()));
    ok && matches!(read_frame(&mut s).await, Ok(f) if f.len() == ping_bytes)
}

/// Least-squares slope of `ys` over batch index; skips the first
/// `skip` points (warmup). Returns (slope_per_batch, r_squared).
fn slope(ys: &[f64], skip: usize) -> (f64, f64) {
    let pts: Vec<(f64, f64)> = ys
        .iter()
        .enumerate()
        .skip(skip)
        .map(|(i, y)| (i as f64, *y))
        .collect();
    if pts.len() < 2 {
        return (0.0, 0.0);
    }
    let n = pts.len() as f64;
    let mx = pts.iter().map(|p| p.0).sum::<f64>() / n;
    let my = pts.iter().map(|p| p.1).sum::<f64>() / n;
    let mut num = 0.0;
    let mut den = 0.0;
    for (x, y) in &pts {
        num += (x - mx) * (y - my);
        den += (x - mx) * (x - mx);
    }
    if den == 0.0 {
        return (0.0, 0.0);
    }
    let slope = num / den;
    let ss_tot: f64 = pts.iter().map(|(_, y)| (y - my) * (y - my)).sum();
    let ss_res: f64 = pts
        .iter()
        .map(|(x, y)| {
            let e = y - (my + slope * (x - mx));
            e * e
        })
        .sum();
    let r2 = if ss_tot > 0.0 {
        1.0 - ss_res / ss_tot
    } else {
        1.0
    };
    (slope, r2)
}

/// Run churn batches and sample the server process after each. Emits
/// one `batch=` line per batch (pairs mode) plus a final summary.
#[allow(clippy::too_many_arguments)]
async fn churn(
    socks: &str,
    target: &str,
    batches: usize,
    batch_size: usize,
    concurrency: usize,
    ping_bytes: usize,
    settle_secs: u64,
    sample_pid: Option<u32>,
    abandon_rate: f64,
    unreachable_rate: f64,
    udp_magic: bool,
    dns_magic: bool,
    pairs: bool,
) -> anyhow::Result<()> {
    let mut rss_series: Vec<f64> = Vec::new();
    let mut fd_series: Vec<usize> = Vec::new();
    let mut thr_series: Vec<usize> = Vec::new();
    let mut ok_total = 0usize;
    let mut err_total = 0usize;

    let workers = concurrency.max(1);
    let per_worker = batch_size.div_ceil(workers);

    for b in 0..batches {
        let t0 = Instant::now();
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let socks = socks.to_string();
            let target = target.to_string();
            handles.push(tokio::spawn(async move {
                let mut ok = 0usize;
                let mut err = 0usize;
                for _ in 0..per_worker {
                    let (unreachable, abandon) = {
                        let mut rng = thread_rng();
                        (
                            rng.gen_bool(unreachable_rate.clamp(0.0, 1.0)),
                            rng.gen_bool(abandon_rate.clamp(0.0, 1.0)) && !udp_magic && !dns_magic,
                        )
                    };
                    let tgt = if unreachable {
                        UNREACHABLE_TARGET
                    } else {
                        &target
                    };
                    if churn_one(&socks, tgt, ping_bytes, abandon, udp_magic, dns_magic).await {
                        ok += 1;
                    } else {
                        err += 1;
                    }
                }
                (ok, err)
            }));
        }
        for h in handles {
            let (ok, err) = h.await?;
            ok_total += ok;
            err_total += err;
        }
        if settle_secs > 0 {
            tokio::time::sleep(Duration::from_secs(settle_secs)).await;
        }
        let sample = sample_pid.and_then(sample_proc);
        let wall_ms = t0.elapsed().as_secs_f64() * 1e3;
        if let Some(s) = sample {
            rss_series.push(s.rss_kb);
            fd_series.push(s.fd);
            thr_series.push(s.threads);
            if pairs {
                println!(
                    "batch={} rss_kb={:.0} fd={} thr={} ok={} err={} wall_ms={:.0}",
                    b, s.rss_kb, s.fd, s.threads, ok_total, err_total, wall_ms
                );
            } else {
                eprintln!(
                    "batch {} done: rss={:.1}MB fd={} thr={} ok={} err={} ({:.0}ms)",
                    b,
                    s.rss_kb / 1024.0,
                    s.fd,
                    s.threads,
                    ok_total,
                    err_total,
                    wall_ms
                );
            }
        } else {
            eprintln!(
                "batch {} done: ok={} err={} ({:.0}ms) [no sample]",
                b, ok_total, err_total, wall_ms
            );
        }
    }

    if let Some(_pid) = sample_pid {
        // Warmup: skip the first 2 batches (allocator ramp, pools).
        let (rss_slope, r2) = slope(&rss_series, 2);
        let mb_per_batch = rss_slope / 1024.0;
        // Assume the natural cadence of the harness for the summary;
        // the soak script computes MB/h from real wall time.
        if pairs {
            println!("summary_rss_mb_per_batch={:.4}", mb_per_batch);
            println!("summary_rss_r2={:.3}", r2);
            if let Some(first) = rss_series.first() {
                println!("summary_rss_first_kb={:.0}", first);
            }
            if let Some(last) = rss_series.last() {
                println!("summary_rss_last_kb={:.0}", last);
            }
            if let (Some(f), Some(l)) = (fd_series.first(), fd_series.last()) {
                println!("summary_fd_first={}", f);
                println!("summary_fd_last={}", l);
            }
            if let (Some(f), Some(l)) = (thr_series.first(), thr_series.last()) {
                println!("summary_thr_first={}", f);
                println!("summary_thr_last={}", l);
            }
        } else {
            println!(
                "rss slope: {:.3} MB/batch (r2={:.3}); fd {}->{}; thr {}->{}",
                mb_per_batch,
                r2,
                fd_series.first().unwrap_or(&0),
                fd_series.last().unwrap_or(&0),
                thr_series.first().unwrap_or(&0),
                thr_series.last().unwrap_or(&0),
            );
        }
    }
    Ok(())
}
