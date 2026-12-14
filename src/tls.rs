//! TLS configuration: the downstream server side and the upstream client side.
//!
//! rustls with the aws-lc-rs provider (which negotiates the hybrid post-quantum X25519MLKEM768
//! key exchange by default) is used on both sides; there is no OpenSSL dependency. Server
//! certificates are reloaded with the rest of the configuration (SIGHUP or `POST /_proxy/reload`)
//! and apply to new connections only.

use std::{path::Path, sync::Arc};

use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    crypto::{CryptoProvider, aws_lc_rs},
    server::WebPkiClientVerifier,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};

use crate::{
    config::{ServerTlsConfig, UpstreamTlsConfig},
    error::{ProxyError, ProxyResult},
};

fn provider() -> Arc<CryptoProvider> {
    Arc::new(aws_lc_rs::default_provider())
}

fn tls_error(context: &str, reason: impl std::fmt::Display) -> ProxyError {
    ProxyError::Tls {
        context: context.into(),
        reason: reason.to_string(),
    }
}

pub(crate) fn load_certs(path: &Path) -> ProxyResult<Vec<CertificateDer<'static>>> {
    let context = path.display().to_string();
    let certs = CertificateDer::pem_file_iter(path)
        .map_err(|error| tls_error(&context, error))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| tls_error(&context, error))?;
    if certs.is_empty() {
        return Err(tls_error(&context, "no PEM certificates found"));
    }
    Ok(certs)
}

pub(crate) fn load_key(path: &Path) -> ProxyResult<PrivateKeyDer<'static>> {
    PrivateKeyDer::from_pem_file(path)
        .map_err(|error| tls_error(&path.display().to_string(), error))
}

fn root_store(path: &Path) -> ProxyResult<RootCertStore> {
    let mut roots = RootCertStore::empty();
    for cert in load_certs(path)? {
        roots
            .add(cert)
            .map_err(|error| tls_error(&path.display().to_string(), error))?;
    }
    Ok(roots)
}

/// Builds the downstream HTTP/3 (QUIC / TLS 1.3) server configuration with ALPN `h3`.
pub(crate) fn quic_server_config(config: &ServerTlsConfig) -> ProxyResult<Arc<ServerConfig>> {
    let provider = provider();
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| tls_error("http3", error))?;
    let builder = match &config.client_ca_file {
        Some(ca) => {
            let verifier =
                WebPkiClientVerifier::builder_with_provider(Arc::new(root_store(ca)?), provider)
                    .build()
                    .map_err(|error| tls_error("client_ca_file", error))?;
            builder.with_client_cert_verifier(verifier)
        }
        None => builder.with_no_client_auth(),
    };
    let mut server = builder
        .with_single_cert(load_certs(&config.cert_file)?, load_key(&config.key_file)?)
        .map_err(|error| tls_error(&config.cert_file.display().to_string(), error))?;
    server.max_early_data_size = u32::MAX;
    server.alpn_protocols = vec![b"h3".to_vec()];
    Ok(Arc::new(server))
}

/// Builds the downstream server configuration. ALPN offers `h2` when HTTP/2 is enabled.
pub(crate) fn server_config(
    config: &ServerTlsConfig,
    http2: bool,
) -> ProxyResult<Arc<ServerConfig>> {
    let provider = provider();
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|error| tls_error("server", error))?;
    let builder = match &config.client_ca_file {
        Some(ca) => {
            let verifier =
                WebPkiClientVerifier::builder_with_provider(Arc::new(root_store(ca)?), provider)
                    .build()
                    .map_err(|error| tls_error("client_ca_file", error))?;
            builder.with_client_cert_verifier(verifier)
        }
        None => builder.with_no_client_auth(),
    };
    let mut server = builder
        .with_single_cert(load_certs(&config.cert_file)?, load_key(&config.key_file)?)
        .map_err(|error| tls_error(&config.cert_file.display().to_string(), error))?;
    server.alpn_protocols = if http2 {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        vec![b"http/1.1".to_vec()]
    };
    Ok(Arc::new(server))
}

/// Builds the upstream client configuration: a custom CA bundle or the Mozilla roots, and an
/// optional client certificate for mutual TLS.
pub(crate) fn client_config(config: Option<&UpstreamTlsConfig>) -> ProxyResult<ClientConfig> {
    let roots = match config.and_then(|tls| tls.ca_file.as_deref()) {
        Some(path) => root_store(path)?,
        None => RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        },
    };
    let builder = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|error| tls_error("upstream", error))?
        .with_root_certificates(roots);
    let cert = config.and_then(|tls| tls.client_cert_file.as_deref());
    let key = config.and_then(|tls| tls.client_key_file.as_deref());
    match (cert, key) {
        (Some(cert), Some(key)) => builder
            .with_client_auth_cert(load_certs(cert)?, load_key(key)?)
            .map_err(|error| tls_error(&cert.display().to_string(), error)),
        (None, None) => Ok(builder.with_no_client_auth()),
        _ => Err(tls_error(
            "upstream_tls",
            "client_cert_file and client_key_file must be set together",
        )),
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct UpstreamTlsFingerprint {
    ca: Option<(u64, u64)>,
    client_cert: Option<(u64, u64)>,
    client_key: Option<(u64, u64)>,
}

/// Fingerprints the upstream TLS files on disk so reloads pick up rotated certificates/CAs
/// without needlessly dropping warm connection pools when the files are unchanged.
pub(crate) fn upstream_tls_fingerprint(
    config: Option<&UpstreamTlsConfig>,
) -> UpstreamTlsFingerprint {
    let Some(tls) = config else {
        return UpstreamTlsFingerprint::default();
    };
    UpstreamTlsFingerprint {
        ca: file_fingerprint(tls.ca_file.as_deref()),
        client_cert: file_fingerprint(tls.client_cert_file.as_deref()),
        client_key: file_fingerprint(tls.client_key_file.as_deref()),
    }
}

fn file_fingerprint(path: Option<&Path>) -> Option<(u64, u64)> {
    let bytes = std::fs::read(path?).ok()?;
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in &bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    Some((bytes.len() as u64, hash))
}
