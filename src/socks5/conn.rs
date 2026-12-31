use std::time::Duration;

use log::trace;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{
    connector::Connector,
    io_util::ct_eq,
    proxy::{Proxy, RelayRole},
};

use super::{
    Result,
    error::Error,
    proto::{Addr, Command, Method, Reply, Version},
};

/// Handle one SOCKS5 connection (RFC 1928 + optional RFC 1929 auth) using
/// stack buffers and proper `read_exact` framing, then run `Proxy`.
pub async fn handle_connection<IO, C>(
    mut io: IO,
    connector: &C,
    users: &[(String, String)],
    bandwidth: usize,
    half_close_timeout: Option<Duration>,
) -> Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    C: Connector,
{
    // 1. Greeting: [VER][NMETHODS][METHODS...]
    let mut hdr = [0u8; 2];
    if io.read_exact(&mut hdr).await.is_err() {
        return Err(Error::ConnectionClose);
    }
    if hdr[0] != 5 {
        return Err(Error::InvalidVersion(hdr[0]));
    }
    let nmethods = hdr[1] as usize;
    if nmethods == 0 {
        return Err(Error::InvalidMessage());
    }
    let mut methods_buf = [0u8; 255];
    if io.read_exact(&mut methods_buf[..nmethods]).await.is_err() {
        return Err(Error::ConnectionClose);
    }

    let want = if users.is_empty() {
        Method::NoAuth
    } else {
        Method::UsernamePassword
    };
    let want_u8 = want.get_u8();
    let chosen = if methods_buf[..nmethods].contains(&want_u8) {
        want
    } else {
        Method::NoAcceptableMethod
    };
    let going_auth = matches!(chosen, Method::UsernamePassword);
    let reply = [5u8, chosen.get_u8()];
    trace!("socks5 negotiation reply: {reply:?}");
    io.write_all(&reply)
        .await
        .map_err(|_| Error::ConnectionClose)?;
    io.flush().await.map_err(|_| Error::ConnectionClose)?;
    if matches!(chosen, Method::NoAcceptableMethod) {
        return Err(Error::AuthFailed());
    }

    // 2. Optional RFC 1929 username/password subnegotiation
    if going_auth {
        let mut ahdr = [0u8; 2];
        if io.read_exact(&mut ahdr).await.is_err() {
            return Err(Error::ConnectionClose);
        }
        if ahdr[0] != 0x01 {
            return Err(Error::InvalidMessage());
        }
        let ulen = ahdr[1] as usize;
        let mut ubuf = [0u8; 255];
        if io.read_exact(&mut ubuf[..ulen]).await.is_err() {
            return Err(Error::ConnectionClose);
        }
        let plen = io.read_u8().await.map_err(|_| Error::ConnectionClose)? as usize;
        let mut pbuf = [0u8; 255];
        if io.read_exact(&mut pbuf[..plen]).await.is_err() {
            return Err(Error::ConnectionClose);
        }
        let ok = users
            .iter()
            .any(|(u, p)| ct_eq(&ubuf[..ulen], u.as_bytes()) && ct_eq(&pbuf[..plen], p.as_bytes()));
        io.write_all(&[0x01, if ok { 0x00 } else { 0xFF }])
            .await
            .map_err(|_| Error::ConnectionClose)?;
        io.flush().await.map_err(|_| Error::ConnectionClose)?;
        if !ok {
            return Err(Error::AuthFailed());
        }
    }

    // 3. Request: [VER][CMD][RSV][ATYP][DST.ADDR][DST.PORT]
    let mut rhdr = [0u8; 4];
    if io.read_exact(&mut rhdr).await.is_err() {
        return Err(Error::ConnectionClose);
    }
    if rhdr[0] != 5 {
        return Err(Error::InvalidVersion(rhdr[0]));
    }
    let cmd = Command::new(rhdr[1])?;
    if !matches!(cmd, Command::Connect) {
        return Err(Error::InvalidCommand(rhdr[1]));
    }

    let mut addr_buf = [0u8; 259];
    addr_buf[0] = rhdr[3];
    let total_len = match rhdr[3] {
        1 => 7,
        4 => 19,
        3 => {
            let dlen = io.read_u8().await.map_err(|_| Error::ConnectionClose)? as usize;
            addr_buf[1] = dlen as u8;
            2 + dlen + 2
        }
        _ => return Err(Error::InvalidAddress),
    };
    let read_start = if rhdr[3] == 3 { 2 } else { 1 };
    if io
        .read_exact(&mut addr_buf[read_start..total_len])
        .await
        .is_err()
    {
        return Err(Error::ConnectionClose);
    }
    let addr = Addr::new(&addr_buf[..total_len])?;

    // 4. Connect remote and reply
    let remote = connector.connect(addr.clone()).await?;
    trace!("Remote connected.");
    let mut rep = [0u8; 3 + 259];
    rep[0] = 5;
    rep[1] = Reply::Succeeded.encode();
    rep[2] = 0;
    let mut enc = [0u8; 259];
    let alen = addr.encode_to_array(&mut enc);
    rep[3..3 + alen].copy_from_slice(&enc[..alen]);
    let _ = (Version::V5,);
    io.write_all(&rep[..3 + alen])
        .await
        .map_err(|_| Error::ConnectionClose)?;
    io.flush().await.map_err(|_| Error::ConnectionClose)?;

    // 5. Bidirectional relay
    std::pin::pin!(
        Proxy::new(io, remote, bandwidth)
            .with_half_close_timeout(half_close_timeout)
            .with_role(RelayRole::Socks5)
    )
    .await?;
    Ok(())
}
