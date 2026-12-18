use std::str::Utf8Error;

use quinn::crypto::rustls::NoInitialCipherSuite;
use rcgen::Error as RcgenError;
use rustls::Error as RustlsError;
use rustls_pki_types::pem::Error as PemError;
use thiserror::Error;
use tokio::sync::oneshot;
use tracing::dispatcher::SetGlobalDefaultError;

#[derive(Error, Debug)]
pub enum Error {
    /// Server down
    #[error("Server is down.")]
    ServerDown,
    #[error("SetGlobalDefaultError")]
    SetGlobalDefaultError(#[from] SetGlobalDefaultError),
    /// First byte of protocol is not implemented.
    #[error("Wrong protocol.")]
    WrongProtocol,
    #[error("Wrong password.")]
    WrongPassword,
    #[error("Failed to open remote addr")]
    OpenRemoteAddrError,
    /// The relay-open handshake (open_bi + address + the server's
    /// connect to the destination) did not complete in time.
    #[error("relay open timed out")]
    RelayOpenTimeout,
    /// The relay-open timed out *and* the connection received no packet
    /// while it was pending: the path is blacked out even though quinn's
    /// idle timeout has not fired yet. Connection-level.
    #[error("connection stalled: no packets received during relay open")]
    ConnectionStalled,
    /// Establishing a fresh connection (handshake + password auth) did
    /// not complete within the handshake bound.
    #[error("connect timed out")]
    ConnectTimeout,
    #[error("Connection closed")]
    ConnectionClose,
    /// Buffer is empty.
    #[error("Empty buffer.")]
    EmptyBuffer,
    /// Empty password.
    #[error("Empty password.")]
    EmptyPassword,
    /// Parse password from [u8] to String failed.
    #[error("Parse password failed.")]
    ParsePasswordFail,
    #[error("Empty host.")]
    EmptyHost,
    /// Parse host from [u8] to String failed.
    #[error("Parse host failed.")]
    ParseHostFail,
    #[error("Empty port.")]
    EmptyPort,
    #[error("Parse port failed.")]
    ParsePortFail,
    #[error("Parse error")]
    ParseError,
    #[error("Known protocol kind")]
    UnknownProtocolKindError,
    #[error("Unknown remote host")]
    UnknownRemoteHost,
    #[error("Poll from server lost error.")]
    PollServerDriverLostError,
    #[error("io error: {0}")]
    IoError(#[from] std::io::Error),
    #[error("Generate key or cert error: {0}")]
    RcgenError(#[from] RcgenError),
    #[error("Parse key or cert error: {0}")]
    CertParseError(#[from] NoInitialCipherSuite),
    #[error("TlsError: {0}")]
    TlsError(#[from] RustlsError),
    #[error("Pem error: {0}")]
    PemError(#[from] PemError),
    #[error("Invalid DNS name: {0}")]
    InvalidDnsName(#[from] rustls_pki_types::InvalidDnsNameError),

    #[error("Open remote error")]
    OpenRemoteError,

    #[error("Recvive error from channel: {0}")]
    OneshotRecvError(#[from] oneshot::error::RecvError),

    #[error("Stream read close.")]
    StreamClose,
    #[error("Stream write zero.")]
    StreamWriteZero,

    #[error("Cannot recv proxy streams")]
    RecvProxyStreamError,
    ///cert
    #[error("webpki error")]
    WebPkiError,

    #[error("Socks lib error: {0}")]
    Socs5LibError(#[from] crate::socks5::error::Error),

    #[error("Utf8 error")]
    Utf8Error(#[from] Utf8Error),

    #[error("Send stream error.")]
    SendStreamError,
    #[error("Send stream is not ready")]
    SendStreamNotReadyError,
    #[error("Empty remote address")]
    EmptyRemoteAddrError,
    #[error("Not binded")]
    NotBindedError,
    #[error("Not connected")]
    NotConnectedError,
    #[error("Quinn read error: {0}")]
    QuinnReadError(#[from] quinn::ReadError),
    #[error("Quinn write error: {0}")]
    QuinnWriteError(#[from] quinn::WriteError),
    #[error("Quinn connect error: {0}")]
    QuinnConnectingError(#[from] quinn::ConnectError),
    #[error("Quinn connection error: {0}")]
    QuinnConnectionError(#[from] quinn::ConnectionError),
    #[error("QUinn read exact error: {0}")]
    QuinnReadExactError(#[from] quinn::ReadExactError),
    #[error("Invalid private key: {0}")]
    InvalidPrivateKey(String),
    #[error("KCP error: {0}")]
    KcpError(#[from] kcp::Error),
}

pub type Result<T> = std::result::Result<T, Error>;
