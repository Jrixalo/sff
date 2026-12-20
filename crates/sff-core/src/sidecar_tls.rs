//! Shared dual-stack TCP and mandatory mTLS transport helpers for SFF sidecars
//! (`resume` on port 53318 and `sff-v1` fast mode on port 53319).

use crate::device_cert::DeviceIdentity;
use crate::peers::PeerStore;
use anyhow::{Context, Result};
use localsend::crypto::cert::{fingerprint_from_cert_der, verify_cert_from_der};
use localsend::socket2::{Domain, Protocol, SockAddr, Socket, Type};
use localsend::tokio_rustls::{TlsAcceptor, TlsConnector, client, server};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, Error, OtherError, RootCertStore,
    SignatureScheme,
};
use std::fmt::{Debug, Display, Formatter};
use std::net::{Ipv6Addr, SocketAddrV6};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

/// Authentication and authorization configuration shared by SFF mTLS sidecars.
#[derive(Clone)]
pub struct SidecarAuthConfig {
    pub identity: Arc<DeviceIdentity>,
    pub pin: Option<String>,
    pub auto_accept: bool,
    pub peer_store: Option<Arc<Mutex<PeerStore>>>,
}

#[derive(Debug)]
struct RejectedSidecarCert(String);

impl Display for RejectedSidecarCert {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RejectedSidecarCert {}

fn rejected(reason: String) -> Error {
    Error::InvalidCertificate(CertificateError::Other(OtherError(Arc::new(
        RejectedSidecarCert(reason),
    ))))
}

struct SidecarClientCertVerifier {
    inner: Arc<dyn ClientCertVerifier>,
}

impl SidecarClientCertVerifier {
    fn try_new(own_cert_pem: &str) -> Result<Self> {
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(own_cert_pem.as_bytes())?)
            .context("failed to add local cert to sidecar client verifier root store")?;
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let inner = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .context("failed to build sidecar client cert verifier")?;
        Ok(Self { inner })
    }
}

impl Debug for SidecarClientCertVerifier {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        self.inner.fmt(f)
    }
}

impl ClientCertVerifier for SidecarClientCertVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        cert: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        verify_cert_from_der(cert.as_ref(), None)
            .map_err(|e| rejected(format!("client certificate is not valid: {e:#}")))?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

struct SidecarServerCertVerifier {
    inner: Arc<dyn ServerCertVerifier>,
    expected_fingerprint: Option<String>,
}

impl SidecarServerCertVerifier {
    fn try_new(own_cert_pem: &str, expected_fingerprint: Option<String>) -> Result<Self> {
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(own_cert_pem.as_bytes())?)
            .context("failed to add local cert to sidecar server verifier root store")?;
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .context("failed to build sidecar server cert verifier")?;
        Ok(Self {
            inner,
            expected_fingerprint: expected_fingerprint.map(|f| f.to_ascii_uppercase()),
        })
    }
}

impl Debug for SidecarServerCertVerifier {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        self.inner.fmt(f)
    }
}

impl ServerCertVerifier for SidecarServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        verify_cert_from_der(end_entity.as_ref(), None)
            .map_err(|e| rejected(format!("server certificate is not valid: {e:#}")))?;
        if let Some(expected) = &self.expected_fingerprint {
            let actual = fingerprint_from_cert_der(end_entity.as_ref());
            if &actual != expected {
                return Err(rejected(format!(
                    "server certificate fingerprint mismatch: expected {expected}, got {actual}"
                )));
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Bind a dual-stack IPv4+IPv6 TCP listener (falling back to IPv4 if IPv6 is disabled).
pub async fn bind_dual_stack_tcp(port: u16) -> Result<TcpListener> {
    let dual = (|| -> std::io::Result<TcpListener> {
        let socket = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))?;
        socket.set_reuse_address(true)?;
        socket.set_only_v6(false)?;
        let addr = SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0);
        socket.bind(&SockAddr::from(addr))?;
        socket.listen(128)?;
        socket.set_nonblocking(true)?;
        let std_listener: std::net::TcpListener = socket.into();
        TcpListener::from_std(std_listener)
    })();

    match dual {
        Ok(listener) => Ok(listener),
        Err(v6_err) => {
            tracing::warn!(
                "Dual-stack IPv6 bind on port {port} unavailable ({v6_err}); falling back to IPv4"
            );
            TcpListener::bind(("0.0.0.0", port))
                .await
                .with_context(|| format!("failed to bind sidecar TCP listener on port {port}"))
        }
    }
}

/// Build an mTLS server acceptor requiring a valid peer client certificate.
pub fn build_sidecar_tls_acceptor(identity: &DeviceIdentity) -> Result<TlsAcceptor> {
    let certs = vec![CertificateDer::from_pem_slice(
        identity.certificate_pem.as_bytes(),
    )?];
    let key = PrivateKeyDer::from_pem_slice(identity.private_key_pem.as_bytes())?;
    let verifier = SidecarClientCertVerifier::try_new(&identity.certificate_pem)?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("failed to configure sidecar TLS server versions")?
        .with_client_cert_verifier(Arc::new(verifier))
        .with_single_cert(certs, key)
        .context("failed to build sidecar TLS server config")?;
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

/// Build an mTLS client connector presenting `identity` and optionally pinning the server SHA-256.
pub fn build_sidecar_tls_connector(
    identity: &DeviceIdentity,
    expected_fingerprint: Option<&str>,
) -> Result<TlsConnector> {
    let certs = vec![CertificateDer::from_pem_slice(
        identity.certificate_pem.as_bytes(),
    )?];
    let key = PrivateKeyDer::from_pem_slice(identity.private_key_pem.as_bytes())?;
    let verifier = SidecarServerCertVerifier::try_new(
        &identity.certificate_pem,
        expected_fingerprint.map(|s| s.to_string()),
    )?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("failed to configure sidecar TLS client versions")?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_client_auth_cert(certs, key)
        .context("failed to build sidecar TLS client config")?;
    Ok(TlsConnector::from(Arc::new(cfg)))
}

/// Connect to an SFF sidecar over TCP + mTLS, enforcing optional SHA-256 server fingerprint pinning.
pub async fn connect_sidecar_tls(
    addr: &str,
    identity: &DeviceIdentity,
    expected_fingerprint: Option<&str>,
) -> Result<client::TlsStream<TcpStream>> {
    let stream = TcpStream::connect(addr)
        .await
        .with_context(|| format!("failed to connect to sidecar at {addr}"))?;
    let _ = stream.set_nodelay(true);
    let connector = build_sidecar_tls_connector(identity, expected_fingerprint)?;
    let server_name = ServerName::try_from("sff.local").expect("valid static server name");
    connector
        .connect(server_name, stream)
        .await
        .with_context(|| format!("mTLS handshake failed with sidecar at {addr}"))
}

/// Extract the uppercase SHA-256 fingerprint of the mTLS-verified client certificate.
pub fn extract_verified_client_fingerprint(
    stream: &server::TlsStream<TcpStream>,
) -> Result<String> {
    let cert = stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
        .context("missing mTLS client certificate")?;
    Ok(fingerprint_from_cert_der(cert.as_ref()))
}

fn pin_matches(expected: &str, supplied: Option<&str>) -> bool {
    let Some(supplied) = supplied else {
        return false;
    };
    let a = expected.as_bytes();
    let b = supplied.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Enforce PIN + mTLS trust/auto-accept policy and resolve the target save directory.
pub async fn authorize_sidecar_peer(
    auth: &SidecarAuthConfig,
    verified_fingerprint: &str,
    supplied_pin: Option<&str>,
    default_save_dir: &Path,
) -> std::result::Result<PathBuf, &'static str> {
    if let Some(expected_pin) = auth.pin.as_deref()
        && !pin_matches(expected_pin, supplied_pin)
    {
        return Err("invalid_pin");
    }

    if let Some(store) = &auth.peer_store {
        let guard = store.lock().await;
        if !guard.should_auto_accept(Some(verified_fingerprint), auth.auto_accept) {
            return Err("unauthorized");
        }
        Ok(guard.save_dir_for(Some(verified_fingerprint), default_save_dir))
    } else if auth.auto_accept {
        Ok(default_save_dir.to_path_buf())
    } else {
        Err("unauthorized")
    }
}
