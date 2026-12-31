use lib::connector::LocalConnector;
use lib::error::Result;
use lib::{
    connector::QuicConnector,
    generate_key_and_cert_der,
    quic::{self, server::Server},
};

#[tokio::test]
#[ignore = "integration test"]
pub async fn server_test() -> Result<()> {
    let _ = env_logger::try_init();
    let connector = LocalConnector::default();
    let key_cert = generate_key_and_cert_der("tls", "org", "examples")?;
    let mut server = Server::new(connector, key_cert, 3333, String::from("pwd"), 8024, None)?;
    server.run().await?;
    Ok(())
}

#[tokio::test]
#[ignore = "integration test"]
pub async fn client_test() -> Result<()> {
    let _ = env_logger::try_init();
    let (_, cert) = generate_key_and_cert_der("tls", "org", "examples")?;
    let quic_client = quic::client::ClientActorHndler::new(
        "localhost".to_string(),
        3333,
        Some(cert),
        "pwd".as_bytes().to_vec(),
        None,
    )
    .await?;
    let connector = QuicConnector::new(quic_client);
    let mut socks_server =
        lib::socks5::server::Server::new(None, None, false, vec![], connector, 8024).await?;
    socks_server.run().await?;
    Ok(())
}
