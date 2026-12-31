#[cfg(feature = "cli")]
use std::path::PathBuf;
use std::{fs, path::Path, sync::Arc};

use error::Result;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};

pub mod bundle;
pub mod config;
pub mod connector;
pub mod dispatch;
pub mod dns;
pub mod error;
pub mod httpfetch;
pub mod httpin;
pub mod io_util;
pub mod kcp;
pub mod mem;
pub mod proxy;
pub mod quic;
pub mod routing;
pub mod socks5;
#[cfg(feature = "cli")]
pub mod status;
pub mod tcp;
pub mod tproxy;
#[cfg(feature = "tun-mode")]
pub mod tun;
pub mod tunnel;
pub mod udp;

/// ALPN protocol identifier used by the QUIC transport.
pub const ALPN_QUIC: &[&[u8]] = &[b"magicalane-1"];

/// Cached `ring`-backed rustls crypto provider with X25519 preferred.
pub fn tls_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    static PROVIDER: std::sync::OnceLock<Arc<rustls::crypto::CryptoProvider>> =
        std::sync::OnceLock::new();
    // Intentionally stay on `ring` without pulling in `aws-lc-rs`, and keep
    // X25519 first (rustls 0.23.49 moved SECP384R1 ahead of X25519, adding
    // ~2.7 ms per TLS handshake).
    #[allow(deprecated)]
    let provider = PROVIDER.get_or_init(|| {
        let mut p = rustls::crypto::ring::default_provider();
        p.kx_groups = vec![
            rustls::crypto::ring::kx_group::X25519,
            rustls::crypto::ring::kx_group::SECP256R1,
            rustls::crypto::ring::kx_group::SECP384R1,
        ];
        Arc::new(p)
    });
    Arc::clone(provider)
}

/// Install the shared `ring`-backed provider as the process default (idempotent).
pub fn install_default_crypto_provider() {
    let _ = (*tls_crypto_provider()).clone().install_default();
}

/// Build a rustls client config builder backed by [`tls_crypto_provider`].
pub fn tls_client_config_builder()
-> rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier> {
    rustls::ClientConfig::builder_with_provider(tls_crypto_provider())
        .with_safe_default_protocol_versions()
        .expect("ring crypto provider supports safe default TLS versions")
}

fn tls_server_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    static PROVIDER: std::sync::OnceLock<Arc<rustls::crypto::CryptoProvider>> =
        std::sync::OnceLock::new();
    // rustls 0.23.49 ranks secp384r1 ahead of X25519 in server/hs.rs, forcing
    // a HelloRetryRequest + P-384 ECDHE (+~2.7 ms) whenever secp384r1 is
    // enabled. Offering [X25519, SECP256R1] keeps 1-RTT X25519 handshakes.
    #[allow(deprecated)]
    let provider = PROVIDER.get_or_init(|| {
        let mut p = rustls::crypto::ring::default_provider();
        p.kx_groups = vec![
            rustls::crypto::ring::kx_group::X25519,
            rustls::crypto::ring::kx_group::SECP256R1,
        ];
        Arc::new(p)
    });
    Arc::clone(provider)
}

/// Build a rustls server config builder backed by [`tls_server_crypto_provider`].
pub fn tls_server_config_builder()
-> rustls::ConfigBuilder<rustls::ServerConfig, rustls::WantsVerifier> {
    rustls::ServerConfig::builder_with_provider(tls_server_crypto_provider())
        .with_safe_default_protocol_versions()
        .expect("ring crypto provider supports safe default TLS versions")
}

/// Build a quinn `TransportConfig` from optional tuning.
///
/// Defaults: congestion control per `QuicTuning` (bbr), a 1024-stream
/// cap, and liveness settings sized for a long-lived gateway tunnel
/// carrying request/response traffic with long silent waits (LLM
/// prefill, slow origins). quinn's stock 30 s idle timeout with no
/// keep-alive tears the shared connection — and every tunneled TCP flow
/// on it — down whenever no packet is *received* for 30 s, even though
/// both peers are fine; see docs/reports/2026-11-28-quic-connection-stability.md.
pub const DEFAULT_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
pub const DEFAULT_KEEP_ALIVE: std::time::Duration = std::time::Duration::from_secs(15);

pub fn transport_config(tuning: Option<&config::QuicTuning>) -> Arc<quinn::TransportConfig> {
    let mut tc = quinn::TransportConfig::default();
    // Raised from quinn's stock 100: every relay is one bi-stream and a
    // LAN gateway accumulates far more concurrent connections than that
    // (browsers + several devices). At the cap open_bi() pends and new
    // connections stall silently until older ones close — observed in
    // production as intermittent ~minute-long outages of new flows.
    tc.max_concurrent_bidi_streams(quinn::VarInt::from(
        tuning
            .and_then(|t| t.max_concurrent_bi_streams)
            .unwrap_or(1024),
    ));
    let secs =
        |v: Option<u64>, d: std::time::Duration| v.map(std::time::Duration::from_secs).unwrap_or(d);
    let idle = secs(tuning.and_then(|t| t.idle_timeout), DEFAULT_IDLE_TIMEOUT);
    // `TryFrom<Duration>` only fails beyond VarInt's range; fall back to
    // the default instead of panicking on a bad config value.
    let idle: quinn::IdleTimeout = idle
        .try_into()
        .unwrap_or(quinn::VarInt::from(DEFAULT_IDLE_TIMEOUT.as_millis() as u32).into());
    tc.max_idle_timeout(Some(idle));
    let keep_alive = secs(tuning.and_then(|t| t.keep_alive), DEFAULT_KEEP_ALIVE);
    tc.keep_alive_interval((!keep_alive.is_zero()).then_some(keep_alive));
    if let Some(t) = tuning {
        let factory: std::sync::Arc<dyn quinn::congestion::ControllerFactory + Send + Sync> =
            match t.congestion_name() {
                "bbr" => Arc::new(quinn::congestion::BbrConfig::default()),
                "new-reno" | "newreno" | "reno" => {
                    Arc::new(quinn::congestion::NewRenoConfig::default())
                }
                "cubic" => Arc::new(quinn::congestion::CubicConfig::default()),
                other => {
                    log::warn!("unknown congestion controller {other:?}, falling back to cubic");
                    Arc::new(quinn::congestion::CubicConfig::default())
                }
            };
        tc.congestion_controller_factory(factory);
        if let Some(w) = t.send_window {
            tc.send_window(w);
        }
        if let Some(w) = t.receive_window {
            tc.receive_window(quinn::VarInt::from_u64(w).unwrap_or(quinn::VarInt::MAX));
        }
        if let Some(w) = t.stream_receive_window {
            tc.stream_receive_window(quinn::VarInt::from_u64(w).unwrap_or(quinn::VarInt::MAX));
        }
    }
    Arc::new(tc)
}

#[cfg(feature = "cli")]
pub fn generate_key_and_cert_der(
    qualifier: &str,
    org: &str,
    application: &str,
) -> Result<(PathBuf, PathBuf)> {
    let dirs = directories::ProjectDirs::from(qualifier, org, application).unwrap();
    let path = dirs.data_local_dir();
    let cert_path = path.join("cert.der");
    let key_path = path.join("key.der");
    if !cert_path.exists() || !key_path.exists() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
        let key = cert.signing_key.serialize_der();
        let cert = cert.cert.der();
        fs::create_dir_all(path)?;
        fs::write(&cert_path, cert)?;
        fs::write(&key_path, &key)?;
    }
    Ok((key_path, cert_path))
}

#[cfg(feature = "cli")]
pub fn generate_key_and_cert_pem(
    qualifier: &str,
    org: &str,
    application: &str,
) -> Result<(PathBuf, PathBuf)> {
    let dirs = directories::ProjectDirs::from(qualifier, org, application).unwrap();
    let path = dirs.data_local_dir();
    let cert_path = path.join("cert.pem");
    let key_path = path.join("key.pem");
    if !cert_path.exists() || !key_path.exists() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
        let key = cert.signing_key.serialize_pem();
        let cert = cert.cert.pem();
        fs::create_dir_all(path)?;
        fs::write(&cert_path, cert)?;
        fs::write(&key_path, &key)?;
    }
    Ok((key_path, cert_path))
}

pub fn load_private_key(key_path: &Path) -> Result<PrivateKeyDer<'static>> {
    let key = fs::read(key_path)?;
    let key = if key_path.extension().is_some_and(|x| x == "der") {
        PrivateKeyDer::Pkcs8(rustls_pki_types::PrivatePkcs8KeyDer::from(key))
    } else {
        PrivateKeyDer::from_pem_slice(&key).map_err(|err| match err {
            rustls_pki_types::pem::Error::NoItemsFound => {
                error::Error::InvalidPrivateKey(key_path.display().to_string())
            }
            other => error::Error::PemError(other),
        })?
    };
    Ok(key)
}

pub fn load_private_cert(cert_path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let cert_chain = fs::read(cert_path)?;
    let chain = if cert_path
        .extension()
        .is_some_and(|x| x == "der" || x == "crt")
    {
        // Note: `.crt` files may be PEM-encoded in practice; detect header.
        if cert_chain.starts_with(b"-----BEGIN") {
            CertificateDer::pem_slice_iter(&cert_chain)
                .collect::<std::result::Result<Vec<_>, _>>()?
        } else {
            vec![CertificateDer::from(cert_chain)]
        }
    } else {
        CertificateDer::pem_slice_iter(&cert_chain).collect::<std::result::Result<Vec<_>, _>>()?
    };
    Ok(chain)
}

/// Parse one or more PEM-encoded X.509 certificates from an in-memory string.
pub fn load_certs_from_pem(pem: &str) -> Result<Vec<CertificateDer<'static>>> {
    let certs = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(certs)
}

/// Build a rustls `RootCertStore` from optional inline PEM and/or file path.
/// If neither is supplied, falls back to the bundled Mozilla root store
/// (`webpki-roots`) so servers with public CA certs (e.g. Let's Encrypt)
/// work out of the box without shipping a `ca_path`.
pub fn build_root_store(
    ca_path: Option<&Path>,
    ca_pem: Option<&str>,
) -> Result<rustls::RootCertStore> {
    let mut roots = rustls::RootCertStore::empty();
    let mut custom_requested = false;
    if let Some(pem) = ca_pem
        && !pem.trim().is_empty()
    {
        custom_requested = true;
        let certs = load_certs_from_pem(pem)?;
        if certs.is_empty() {
            return Err(crate::error::Error::IoError(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "ca_pem contained no valid PEM certificates",
            )));
        }
        for cert in certs {
            roots.add(cert)?;
        }
    }
    if let Some(path) = ca_path {
        custom_requested = true;
        let certs = load_private_cert(path)?;
        if certs.is_empty() {
            return Err(crate::error::Error::IoError(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "ca_path {} contained no valid PEM certificates",
                    path.display()
                ),
            )));
        }
        for cert in certs {
            roots.add(cert)?;
        }
    }
    if !custom_requested {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    Ok(roots)
}

#[cfg(test)]
mod cert_tests {
    use super::*;

    #[test]
    fn build_root_store_accepts_inline_pem_and_default_roots() {
        let default_store = build_root_store(None, None).unwrap();
        assert!(!default_store.is_empty(), "webpki roots should be loaded");

        let cert = rcgen::generate_simple_self_signed(vec!["android-test.local".into()]).unwrap();
        let pem = cert.cert.pem();
        let parsed = load_certs_from_pem(&pem).unwrap();
        assert_eq!(parsed.len(), 1);
        let custom_store = build_root_store(None, Some(&pem)).unwrap();
        assert_eq!(custom_store.len(), 1);
    }

    #[test]
    fn build_root_store_rejects_invalid_custom_pem() {
        let err = build_root_store(None, Some("not a valid certificate"));
        assert!(
            err.is_err(),
            "malformed ca_pem must fail closed, not fall back to public roots"
        );
    }
}
