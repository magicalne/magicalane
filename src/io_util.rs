//! Shared zero-cost I/O, framing, domain-normalization, and constant-time
//! comparison helpers used across transports and inbound listeners.

use std::io;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{
    error::{Error, Result},
    socks5::proto::Addr,
};

/// Generate `AsyncRead` and `AsyncWrite` (including vectored writes) for an
/// enum whose variants wrap `Unpin` streams.
#[macro_export]
macro_rules! delegate_async_io {
    (
        $(#[$meta:meta])*
        $vis:vis enum $name:ident $(< $($gen:ident),* >)?
        where { $($wh:tt)* }
        { $( $var:ident $( ($mode:ident) )? ),* $(,)? }
    ) => {
        impl $(< $($gen),* >)? ::tokio::io::AsyncRead for $name $(< $($gen),* >)?
        where
            $($wh)*
        {
            #[inline]
            fn poll_read(
                self: ::std::pin::Pin<&mut Self>,
                cx: &mut ::std::task::Context<'_>,
                buf: &mut ::tokio::io::ReadBuf<'_>,
            ) -> ::std::task::Poll<::std::io::Result<()>> {
                match self.get_mut() {
                    $(
                        $name::$var(s) => $crate::delegate_async_io!(@pin s $(, $mode)?).poll_read(cx, buf),
                    )*
                }
            }
        }

        impl $(< $($gen),* >)? ::tokio::io::AsyncWrite for $name $(< $($gen),* >)?
        where
            $($wh)*
        {
            #[inline]
            fn poll_write(
                self: ::std::pin::Pin<&mut Self>,
                cx: &mut ::std::task::Context<'_>,
                buf: &[u8],
            ) -> ::std::task::Poll<::std::io::Result<usize>> {
                match self.get_mut() {
                    $(
                        $name::$var(s) => $crate::delegate_async_io!(@pin s $(, $mode)?).poll_write(cx, buf),
                    )*
                }
            }

            #[inline]
            fn poll_write_vectored(
                self: ::std::pin::Pin<&mut Self>,
                cx: &mut ::std::task::Context<'_>,
                bufs: &[::std::io::IoSlice<'_>],
            ) -> ::std::task::Poll<::std::io::Result<usize>> {
                match self.get_mut() {
                    $(
                        $name::$var(s) => $crate::delegate_async_io!(@pin s $(, $mode)?).poll_write_vectored(cx, bufs),
                    )*
                }
            }

            #[inline]
            fn is_write_vectored(&self) -> bool {
                match self {
                    $(
                        $name::$var(s) => $crate::delegate_async_io!(@ref s $(, $mode)?).is_write_vectored(),
                    )*
                }
            }

            #[inline]
            fn poll_flush(
                self: ::std::pin::Pin<&mut Self>,
                cx: &mut ::std::task::Context<'_>,
            ) -> ::std::task::Poll<::std::io::Result<()>> {
                match self.get_mut() {
                    $(
                        $name::$var(s) => $crate::delegate_async_io!(@pin s $(, $mode)?).poll_flush(cx),
                    )*
                }
            }

            #[inline]
            fn poll_shutdown(
                self: ::std::pin::Pin<&mut Self>,
                cx: &mut ::std::task::Context<'_>,
            ) -> ::std::task::Poll<::std::io::Result<()>> {
                match self.get_mut() {
                    $(
                        $name::$var(s) => $crate::delegate_async_io!(@pin s $(, $mode)?).poll_shutdown(cx),
                    )*
                }
            }
        }
    };
    (@pin $s:ident, boxed) => { ::std::pin::Pin::new($s.as_mut()) };
    (@pin $s:ident) => { ::std::pin::Pin::new($s) };
    (@ref $s:ident, boxed) => { $s.as_ref() };
    (@ref $s:ident) => { $s };
}

/// Shared wrapper for a transport stream that may be plain or TLS-wrapped
/// (boxed so the enum stays small when plain).
pub enum MaybeTls<P, T> {
    Plain(P),
    Tls(Box<T>),
}

delegate_async_io!(
    pub enum MaybeTls<P, T>
    where {
        P: AsyncRead + AsyncWrite + Unpin,
        T: AsyncRead + AsyncWrite + Unpin,
    }
    { Plain, Tls(boxed) }
);

/// Constant-time-style byte slice equality (avoids early-exit timing leaks
/// on password/token comparisons).
#[inline]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Normalize a domain name into a stack buffer with zero heap allocation:
/// strips leading `.` / `*.` and trailing `.`, ASCII-lowercases.
/// Returns `None` if empty or longer than 255 bytes.
#[inline]
pub fn normalize_domain_into<'a>(raw: &str, buf: &'a mut [u8; 255]) -> Option<&'a str> {
    let mut s = raw.trim_start_matches('.').trim_end_matches('.');
    if let Some(rest) = s.strip_prefix("*.") {
        s = rest.trim_start_matches('.');
    }
    if s.is_empty() || s.len() > buf.len() {
        return None;
    }
    for (dst, &b) in buf[..s.len()].iter_mut().zip(s.as_bytes()) {
        *dst = b.to_ascii_lowercase();
    }
    // Safety: ASCII lowercasing preserves UTF-8 validity because only bytes
    // in b'A'..=b'Z' are mapped to b'a'..=b'z'.
    Some(unsafe { std::str::from_utf8_unchecked(&buf[..s.len()]) })
}

/// Zero-allocation, label-aligned, ASCII case-insensitive suffix match.
/// `qq.com` / `*.qq.com` / `.qq.com.` matches `qq.com` and `a.qq.com`,
/// but not `notqq.com`.
#[inline]
pub fn domain_suffix_match(domain: &str, entry: &str) -> bool {
    let mut e = entry.trim_start_matches('.').trim_end_matches('.');
    if let Some(rest) = e.strip_prefix("*.") {
        e = rest.trim_start_matches('.');
    }
    let d = domain.trim_end_matches('.');
    if e.is_empty() || d.len() < e.len() {
        return false;
    }
    let tail_start = d.len() - e.len();
    if !d.as_bytes()[tail_start..].eq_ignore_ascii_case(e.as_bytes()) {
        return false;
    }
    tail_start == 0 || d.as_bytes()[tail_start - 1] == b'.'
}

/// Zero-allocation ASCII case-insensitive prefix match.
#[inline]
pub fn starts_with_ignore_ascii_case(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len() && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

/// Write `[len u8][passwd]` using a stack buffer, flush, and verify the
/// 1-byte server status (`0` = accepted).
pub async fn write_auth_frame<IO>(io: &mut IO, passwd: &[u8]) -> Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    if passwd.len() > 255 {
        return Err(Error::IoError(io::Error::new(
            io::ErrorKind::InvalidInput,
            "password exceeds 255 bytes",
        )));
    }
    let mut buf = [0u8; 256];
    buf[0] = passwd.len() as u8;
    buf[1..1 + passwd.len()].copy_from_slice(passwd);
    io.write_all(&buf[..1 + passwd.len()]).await?;
    io.flush().await?;
    let mut flag = [0u8; 1];
    io.read_exact(&mut flag).await?;
    if flag[0] != 0 {
        return Err(Error::WrongPassword);
    }
    Ok(())
}

/// Write encoded `Addr` using a stack buffer, flush, and verify the
/// 1-byte server status (`0` = accepted).
pub async fn write_addr_frame<IO>(io: &mut IO, addr: &Addr) -> Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    let mut buf = [0u8; 259];
    let len = addr.encode_to_array(&mut buf);
    io.write_all(&buf[..len]).await?;
    io.flush().await?;
    let mut flag = [0u8; 1];
    io.read_exact(&mut flag).await?;
    if flag[0] != 0 {
        return Err(Error::OpenRemoteAddrError);
    }
    Ok(())
}

/// Server-side password verification using a stack buffer and constant-time
/// comparison: reads `[len u8][passwd]`, sends `[0]` (ok) or `[1]` (reject),
/// flushes, and returns `Err(Error::WrongPassword)` on mismatch.
pub async fn verify_auth_frame<IO>(io: &mut IO, expected: &[u8]) -> Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    let plen = io.read_u8().await? as usize;
    let mut buf = [0u8; 255];
    io.read_exact(&mut buf[..plen]).await?;
    let ok = ct_eq(&buf[..plen], expected);
    io.write_all(&[if ok { 0 } else { 1 }]).await?;
    io.flush().await?;
    if !ok {
        return Err(Error::WrongPassword);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_helpers_match_and_normalize() {
        let mut buf = [0u8; 255];
        assert_eq!(
            normalize_domain_into("*.Example.COM.", &mut buf),
            Some("example.com")
        );
        assert_eq!(
            normalize_domain_into(".sub.Test.io..", &mut buf),
            Some("sub.test.io")
        );
        assert_eq!(normalize_domain_into("", &mut buf), None);
        assert!(domain_suffix_match("WWW.QQ.COM.", "*.qq.com"));
        assert!(domain_suffix_match("qq.com", ".qq.com."));
        assert!(!domain_suffix_match("notqq.com", "qq.com"));
        assert!(!domain_suffix_match("qq.com.evil.io", "qq.com"));
        assert!(!domain_suffix_match("qq.com", ""));
        assert!(starts_with_ignore_ascii_case("Host: example.com", "host:"));
        assert!(!starts_with_ignore_ascii_case("ho", "host:"));
    }

    #[test]
    fn ct_eq_checks_exact_equality() {
        assert!(ct_eq(b"secret", b"secret"));
        assert!(!ct_eq(b"secret", b"secrex"));
        assert!(!ct_eq(b"secret", b"secret1"));
    }
}
