//! Shared dual-stack TCP and mandatory mTLS transport helpers for SFF sidecars
//! (`resume` on port 53318 and `sff-v1` fast mode on port 53319).

use crate::device_cert::DeviceIdentity;
use crate::peers::{PeerStore, resolve_scoped_ipv6_host};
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
use std::collections::HashMap;
use std::fmt::{Debug, Display, Formatter};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

/// One tebibyte in bytes (1,099,511,627,776 bytes).
pub const ONE_TIB: u64 = 1024 * 1024 * 1024 * 1024;
/// Default individual-file limit (1 TiB), configurable higher or lower via [`SidecarLimits`].
pub const DEFAULT_MAX_FILE_BYTES: u64 = ONE_TIB;
/// Default aggregate transfer byte cap (4 TiB), configurable via [`SidecarLimits`].
pub const DEFAULT_MAX_TRANSFER_BYTES: u64 = 4 * ONE_TIB;
/// Default maximum entries per streamed directory manifest segment (segments automatically beyond 10,000).
pub const DEFAULT_MANIFEST_SEGMENT_ENTRIES: usize = 10_000;
/// Default maximum total entries accepted across all segments of a single directory transfer.
pub const DEFAULT_MAX_TOTAL_TRANSFER_ENTRIES: u64 = 1_000_000;
/// Default expiration TTL for persistent directory transfer checkpoints (7 days).
pub const DEFAULT_CHECKPOINT_TTL_SECS: u64 = 7 * 24 * 60 * 60;
/// Default destination free-space safety reserve (64 MiB).
pub const DEFAULT_MIN_FREE_SPACE_RESERVE_BYTES: u64 = 64 * 1024 * 1024;

/// Resource limits, timeouts, and brute-force protection for experimental SFF sidecars.
#[derive(Debug, Clone)]
pub struct SidecarLimits {
    pub handshake_timeout: Duration,
    pub header_read_timeout: Duration,
    pub body_idle_timeout: Duration,
    pub max_concurrent_connections: usize,
    pub session_ttl: Duration,
    pub max_file_bytes: u64,
    pub max_transfer_bytes: u64,
    pub max_batch_files: usize,
    pub max_manifest_segment_entries: usize,
    pub max_total_transfer_entries: u64,
    pub transfer_checkpoint_ttl: Duration,
    pub min_free_space_reserve_bytes: u64,
    /// Optional test override for destination available free space (bytes). `None` queries the OS filesystem.
    pub free_space_override_bytes: Option<u64>,
    pub max_text_bytes: usize,
    pub max_pin_failures: u32,
    pub pin_lockout_window: Duration,
}

impl Default for SidecarLimits {
    fn default() -> Self {
        Self {
            handshake_timeout: Duration::from_secs(10),
            header_read_timeout: Duration::from_secs(15),
            body_idle_timeout: Duration::from_secs(60),
            max_concurrent_connections: 64,
            session_ttl: Duration::from_secs(15 * 60),
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_transfer_bytes: DEFAULT_MAX_TRANSFER_BYTES,
            max_batch_files: DEFAULT_MANIFEST_SEGMENT_ENTRIES,
            max_manifest_segment_entries: DEFAULT_MANIFEST_SEGMENT_ENTRIES,
            max_total_transfer_entries: DEFAULT_MAX_TOTAL_TRANSFER_ENTRIES,
            transfer_checkpoint_ttl: Duration::from_secs(DEFAULT_CHECKPOINT_TTL_SECS),
            min_free_space_reserve_bytes: DEFAULT_MIN_FREE_SPACE_RESERVE_BYTES,
            free_space_override_bytes: None,
            max_text_bytes: 1024 * 1024, // 1 MiB
            max_pin_failures: 5,
            pin_lockout_window: Duration::from_secs(60),
        }
    }
}

#[derive(Debug, Clone)]
struct PinAttemptState {
    failures: u32,
    window_start: Instant,
    locked_until: Option<Instant>,
}

/// Per-IP PIN brute-force rate limiter for sidecar listeners.
#[derive(Debug)]
pub struct PinRateLimiter {
    max_failures: u32,
    window: Duration,
    attempts: StdMutex<HashMap<IpAddr, PinAttemptState>>,
}

impl PinRateLimiter {
    pub fn new(max_failures: u32, window: Duration) -> Self {
        Self {
            max_failures: max_failures.max(1),
            window,
            attempts: StdMutex::new(HashMap::new()),
        }
    }

    /// Verify `supplied_pin` against `expected_pin`, enforcing per-IP lockout after repeated failures.
    pub fn verify(
        &self,
        peer_ip: IpAddr,
        expected_pin: &str,
        supplied_pin: Option<&str>,
    ) -> std::result::Result<(), &'static str> {
        let now = Instant::now();
        let mut guard = self.attempts.lock().unwrap();

        if guard.len() >= 4096 {
            guard.retain(|_, st| {
                st.locked_until.is_some_and(|until| until > now)
                    || now.duration_since(st.window_start) < self.window
            });
        }

        if let Some(st) = guard.get(&peer_ip)
            && st.locked_until.is_some_and(|until| until > now)
        {
            return Err("pin_rate_limited");
        }

        if pin_matches(expected_pin, supplied_pin) {
            guard.remove(&peer_ip);
            return Ok(());
        }

        let entry = guard.entry(peer_ip).or_insert(PinAttemptState {
            failures: 0,
            window_start: now,
            locked_until: None,
        });
        if now.duration_since(entry.window_start) >= self.window {
            entry.failures = 0;
            entry.window_start = now;
            entry.locked_until = None;
        }
        entry.failures = entry.failures.saturating_add(1);
        if entry.failures >= self.max_failures {
            entry.locked_until = Some(now + self.window);
            return Err("pin_rate_limited");
        }
        Err("invalid_pin")
    }
}

/// Accept a sidecar mTLS connection bounded by `handshake_timeout`.
pub async fn accept_sidecar_tls_with_timeout(
    acceptor: &TlsAcceptor,
    stream: TcpStream,
    handshake_timeout: Duration,
) -> Result<server::TlsStream<TcpStream>> {
    match tokio::time::timeout(handshake_timeout, acceptor.accept(stream)).await {
        Ok(Ok(tls)) => Ok(tls),
        Ok(Err(err)) => Err(err).context("sidecar mTLS handshake failed"),
        Err(_) => anyhow::bail!("sidecar mTLS handshake timed out after {handshake_timeout:?}"),
    }
}

fn resolve_sidecar_addr(addr: &str) -> Result<String> {
    if let Some(rest) = addr.strip_prefix('[')
        && let Some((host, tail)) = rest.split_once(']')
    {
        let resolved = resolve_scoped_ipv6_host(host)?;
        return Ok(format!("[{resolved}]{tail}"));
    }
    Ok(addr.to_string())
}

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

/// Bind a sidecar TCP listener to an explicit IP address (e.g. `127.0.0.1` or `::1` for
/// isolated local runtime testing), or fall back to dual-stack wildcard binding when `None`.
pub async fn bind_sidecar_tcp(bind_addr: Option<IpAddr>, port: u16) -> Result<TcpListener> {
    if let Some(ip) = bind_addr {
        let addr = SocketAddr::new(ip, port);
        return TcpListener::bind(addr)
            .await
            .with_context(|| format!("failed to bind sidecar TCP listener on {addr}"));
    }
    bind_dual_stack_tcp(port).await
}

/// Format a sidecar rejection status code into a clear, actionable message while preserving
/// the machine-readable code.
pub fn describe_sidecar_rejection(code: &str) -> String {
    match code {
        "invalid_pin" => format!("receiver rejected transfer ({code}): PIN required or incorrect"),
        "pin_rate_limited" => {
            format!("receiver rejected transfer ({code}): too many failed PIN attempts; wait and retry")
        }
        "unauthorized" => {
            format!("receiver rejected transfer ({code}): peer is not trusted or auto-accept is disabled")
        }
        "transfer_in_progress" | "path_in_use" => {
            format!("receiver rejected transfer ({code}): destination file is already being written by another transfer")
        }
        "file_too_large" => format!("receiver rejected transfer ({code}): file exceeds receiver size limit"),
        "transfer_too_large" => {
            format!("receiver rejected transfer ({code}): aggregate transfer exceeds receiver size limit")
        }
        "batch_too_large" => format!("receiver rejected transfer ({code}): batch exceeds receiver file count limit"),
        "too_many_entries" => {
            format!("receiver rejected transfer ({code}): manifest exceeds receiver entry count limit")
        }
        "text_too_large" => format!("receiver rejected transfer ({code}): text exceeds receiver payload limit"),
        "insufficient_space" => {
            format!("receiver rejected transfer ({code}): insufficient free disk space on destination")
        }
        "symlink_escape" => {
            format!("receiver rejected transfer ({code}): destination contains a symlink outside allowed root")
        }
        "path_traversal" => {
            format!("receiver rejected transfer ({code}): unsafe relative path rejected")
        }
        "path_conflict" => {
            format!("receiver rejected transfer ({code}): destination path conflicts with existing file or directory")
        }
        "manifest_invalid" | "segment_out_of_order" | "invalid_transfer_id" | "invalid_blake3" => {
            format!("receiver rejected transfer ({code}): malformed transfer manifest or metadata")
        }
        "transfer_cancelled" => {
            format!("receiver rejected transfer ({code}): transfer was cancelled and cannot be resumed")
        }
        "transfer_expired" => {
            format!("receiver rejected transfer ({code}): transfer checkpoint has expired")
        }
        "transfer_completed" => {
            format!("receiver rejected transfer ({code}): transfer is already completed")
        }
        "transfer_not_found" => {
            format!("receiver rejected transfer ({code}): unknown transfer_id")
        }
        "checkpoint_corrupt" => {
            format!("receiver rejected transfer ({code}): stored transfer checkpoint is unreadable or corrupt")
        }
        "sha256_mismatch" | "blake3_mismatch" => {
            format!("receiver rejected completed file ({code}): integrity checksum mismatch")
        }
        _ => format!("receiver rejected transfer ({code})"),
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

/// Connect to an SFF sidecar over TCP + mTLS, enforcing optional SHA-256 server fingerprint pinning
/// and bounded connect/handshake timeouts.
pub async fn connect_sidecar_tls(
    addr: &str,
    identity: &DeviceIdentity,
    expected_fingerprint: Option<&str>,
) -> Result<client::TlsStream<TcpStream>> {
    let resolved_addr = resolve_sidecar_addr(addr)?;
    let connect_timeout = Duration::from_secs(10);
    let stream = tokio::time::timeout(connect_timeout, TcpStream::connect(&resolved_addr))
        .await
        .with_context(|| format!("timed out connecting to sidecar at {resolved_addr}"))?
        .with_context(|| format!("failed to connect to sidecar at {resolved_addr}"))?;
    let _ = stream.set_nodelay(true);
    let connector = build_sidecar_tls_connector(identity, expected_fingerprint)?;
    let server_name = ServerName::try_from("sff.local").expect("valid static server name");
    match tokio::time::timeout(connect_timeout, connector.connect(server_name, stream)).await {
        Ok(Ok(tls)) => Ok(tls),
        Ok(Err(err)) => {
            let err_msg = format!("{err:#}");
            if let Some(fp) = expected_fingerprint
                && err_msg.to_lowercase().contains("fingerprint mismatch")
            {
                anyhow::bail!(
                    "TLS fingerprint mismatch for sidecar at {resolved_addr} (expected pinned SHA-256 {fp}): verify peer identity with `sff id` and re-pin if the certificate changed ({err_msg})"
                );
            }
            Err(err).with_context(|| format!("mTLS handshake failed with sidecar at {resolved_addr}"))
        }
        Err(_) => anyhow::bail!("mTLS handshake timed out with sidecar at {resolved_addr}"),
    }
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

    authorize_sidecar_trust(auth, verified_fingerprint, default_save_dir).await
}

/// Enforce rate-limited PIN + mTLS trust/auto-accept policy and resolve the target save directory.
pub async fn authorize_sidecar_peer_with_rate_limit(
    auth: &SidecarAuthConfig,
    pin_limiter: &PinRateLimiter,
    peer_ip: IpAddr,
    verified_fingerprint: &str,
    supplied_pin: Option<&str>,
    default_save_dir: &Path,
) -> std::result::Result<PathBuf, &'static str> {
    if let Some(expected_pin) = auth.pin.as_deref() {
        pin_limiter.verify(peer_ip, expected_pin, supplied_pin)?;
    }

    authorize_sidecar_trust(auth, verified_fingerprint, default_save_dir).await
}

async fn authorize_sidecar_trust(
    auth: &SidecarAuthConfig,
    verified_fingerprint: &str,
    default_save_dir: &Path,
) -> std::result::Result<PathBuf, &'static str> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn pin_rate_limiter_locks_out_after_threshold_and_resets_on_success() {
        let limiter = PinRateLimiter::new(3, Duration::from_secs(60));
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);

        assert_eq!(limiter.verify(ip, "1234", Some("0000")), Err("invalid_pin"));
        assert_eq!(limiter.verify(ip, "1234", Some("1111")), Err("invalid_pin"));
        // 3rd failure triggers lockout.
        assert_eq!(
            limiter.verify(ip, "1234", Some("2222")),
            Err("pin_rate_limited")
        );
        // Even the right PIN is blocked while locked out.
        assert_eq!(
            limiter.verify(ip, "1234", Some("1234")),
            Err("pin_rate_limited")
        );

        // Distinct IP is unaffected and clears its counter on valid PIN.
        let ip2 = IpAddr::V4(Ipv4Addr::new(192, 168, 0, 50));
        assert_eq!(limiter.verify(ip2, "1234", Some("9999")), Err("invalid_pin"));
        assert_eq!(limiter.verify(ip2, "1234", Some("1234")), Ok(()));
    }
}
