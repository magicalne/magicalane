use quinn::crypto::rustls::NoInitialCipherSuite;
use rcgen::Error as RcgenError;
use rustls::Error as RustlsError;
use rustls_pki_types::pem::Error as PemError;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum Error {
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
    /// Empty password.
    #[error("Empty password.")]
    EmptyPassword,
    #[error("Unknown remote host")]
    UnknownRemoteHost,
    #[error("io error: {0}")]
    IoError(#[from] std::io::Error),
    #[error("Generate key or cert error: {0}")]
    RcgenError(Box<RcgenError>),
    #[error("Parse key or cert error: {0}")]
    CertParseError(#[from] NoInitialCipherSuite),
    #[error("TlsError: {0}")]
    TlsError(Box<RustlsError>),
    #[error("Pem error: {0}")]
    PemError(#[from] PemError),
    #[error("Invalid DNS name: {0}")]
    InvalidDnsName(#[from] rustls_pki_types::InvalidDnsNameError),
    #[error("Open remote error")]
    OpenRemoteError,
    #[error("Stream read close.")]
    StreamClose,
    #[error("Socks lib error: {0}")]
    Socs5LibError(#[from] crate::socks5::error::Error),
    #[error("Quinn read error: {0}")]
    QuinnReadError(Box<quinn::ReadError>),
    #[error("Quinn write error: {0}")]
    QuinnWriteError(Box<quinn::WriteError>),
    #[error("Quinn connect error: {0}")]
    QuinnConnectingError(#[from] quinn::ConnectError),
    #[error("Quinn connection error: {0}")]
    QuinnConnectionError(Box<quinn::ConnectionError>),
    #[error("Quinn read exact error: {0}")]
    QuinnReadExactError(Box<quinn::ReadExactError>),
    #[error("Invalid private key: {0}")]
    InvalidPrivateKey(String),
}

impl From<RcgenError> for Error {
    fn from(e: RcgenError) -> Self {
        Self::RcgenError(Box::new(e))
    }
}

impl From<RustlsError> for Error {
    fn from(e: RustlsError) -> Self {
        Self::TlsError(Box::new(e))
    }
}

impl From<quinn::ReadError> for Error {
    fn from(e: quinn::ReadError) -> Self {
        Self::QuinnReadError(Box::new(e))
    }
}

impl From<quinn::WriteError> for Error {
    fn from(e: quinn::WriteError) -> Self {
        Self::QuinnWriteError(Box::new(e))
    }
}

impl From<quinn::ConnectionError> for Error {
    fn from(e: quinn::ConnectionError) -> Self {
        Self::QuinnConnectionError(Box::new(e))
    }
}

impl From<quinn::ReadExactError> for Error {
    fn from(e: quinn::ReadExactError) -> Self {
        Self::QuinnReadExactError(Box::new(e))
    }
}

pub type Result<T> = std::result::Result<T, Error>;
