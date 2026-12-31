pub mod conn;
pub mod error;
pub mod proto;
pub mod server;

pub type Result<T> = std::result::Result<T, error::Error>;
