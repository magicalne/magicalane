use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};

use error::Result;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

pub mod bundle;
pub mod config;
pub mod connector;
pub mod dispatch;
pub mod dns;
pub mod error;
pub mod httpfetch;
pub mod httpin;
pub mod kcp;
pub mod mem;
pub mod proxy;
pub mod quic;
pub mod routing;
pub mod socks5;
pub mod status;
pub mod tcp;
pub mod tproxy;
#[cfg(feature = "tun-mode")]
pub mod tun;
pub mod tunnel;
pub mod udp;

/// ALPN protocol identifier used by the QUIC transport.
pub const ALPN_QUIC: &[&[u8]] = &[b"magicalane-1"];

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
        let key = cert.key_pair.serialize_der();
        let cert = cert.cert.der();
        fs::create_dir_all(path)?;
        fs::write(&cert_path, cert)?;
        fs::write(&key_path, &key)?;
    }
    Ok((key_path, cert_path))
}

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
        let key = cert.key_pair.serialize_pem();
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
        rustls_pemfile::private_key(&mut &key[..])?.ok_or(error::Error::InvalidPrivateKey(
            key_path.display().to_string(),
        ))?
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
            rustls_pemfile::certs(&mut &cert_chain[..]).collect::<std::io::Result<Vec<_>>>()?
        } else {
            vec![CertificateDer::from(cert_chain)]
        }
    } else {
        rustls_pemfile::certs(&mut &cert_chain[..]).collect::<std::io::Result<Vec<_>>>()?
    };
    Ok(chain)
}

/// Parse one or more PEM-encoded X.509 certificates from an in-memory string.
pub fn load_certs_from_pem(pem: &str) -> Result<Vec<CertificateDer<'static>>> {
    let mut cursor = pem.as_bytes();
    let certs = rustls_pemfile::certs(&mut cursor).collect::<std::io::Result<Vec<_>>>()?;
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
    if let Some(pem) = ca_pem {
        if !pem.trim().is_empty() {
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
