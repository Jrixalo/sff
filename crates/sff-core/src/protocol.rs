use crate::device_cert::DeviceIdentity;
use crate::integrity::{
    ConflictPolicy, DestinationDecision, finalize_part, hash_file_blake3, hash_file_sha256,
    part_path_for, resolve_destination_with_reserved,
};
use crate::net_diag::is_virtual_interface_name;
use crate::peers::{PeerRecord, PeerStore, now_unix, resolve_scoped_ipv6_host};
use crate::stats::TransferStats;
use anyhow::{Context, Result};
use localsend::http::client::{ClientError, LsHttpClient, LsHttpClientV2};
use localsend::http::dto_v2::{PrepareUploadRequestDtoV2, RegisterDtoV2};
use localsend::http::server::common::save::FileUploadTarget;
use localsend::http::server::v2::{PrepareUploadDecisionV2, ServerEventV2, SessionEndReasonV2};
use localsend::http::server::web::{WebConfig, WebDownloadConfig, WebDownloadEvent, WebI18n, WebMode, WebPages};
use localsend::http::server::{ServerConfigV2, ServerHandle, TlsConfig, start_with_port};
use localsend::model::discovery::ProtocolType;
use localsend::model::transfer::{FileContent, FileDto, FileMetadata};
use localsend::multicast::{
    DEFAULT_MULTICAST_GROUP, DEFAULT_MULTICAST_GROUP_V6, MulticastConfig, MulticastEvent,
    MulticastHandle, start as start_multicast,
};
use localsend::util::filename::{Rules, sanitize};
use localsend::util::interface::InterfaceFilter;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, Semaphore, mpsc, oneshot};
use tokio_util::sync::CancellationToken;

/// Maximum concurrent outgoing discovery probe tasks spawned from UDP multicast announcements.
const MAX_CONCURRENT_DISCOVERY_PROBES: usize = 16;

/// Maximum distinct `(ip, port)` endpoints probed during a single `discover_peers_v2` scan.
const MAX_DISCOVERY_PROBES_PER_SCAN: usize = 256;

/// Maximum tracked entries in the long-lived receive-server probe deduplication table.
const MAX_PROBE_DEDUP_ENTRIES: usize = 1024;

/// Minimum cooldown between probes to the same `(ip, port)` in the receive-server multicast loop.
const RECEIVE_PROBE_COOLDOWN: Duration = Duration::from_secs(2);

#[derive(Debug)]
struct ProbeDeduplicator {
    cooldown: Duration,
    max_entries: usize,
    in_flight: HashSet<(String, u16)>,
    last_completed: HashMap<(String, u16), Instant>,
}

impl ProbeDeduplicator {
    fn new(cooldown: Duration, max_entries: usize) -> Self {
        Self {
            cooldown,
            max_entries: max_entries.max(1),
            in_flight: HashSet::new(),
            last_completed: HashMap::new(),
        }
    }

    /// Attempt to reserve a probe for `(ip, port)` at `now`.
    /// Returns `false` if already in-flight, within cooldown, or table capacity is saturated.
    fn try_begin_at(&mut self, ip: String, port: u16, now: Instant) -> bool {
        let key = (ip, port);
        if self.in_flight.contains(&key) {
            return false;
        }
        if let Some(&done_at) = self.last_completed.get(&key)
            && now.duration_since(done_at) < self.cooldown
        {
            return false;
        }
        if self.in_flight.len() + self.last_completed.len() >= self.max_entries {
            self.last_completed
                .retain(|_, &mut done_at| now.duration_since(done_at) < self.cooldown);
            if self.in_flight.len() + self.last_completed.len() >= self.max_entries {
                return false;
            }
        }
        self.in_flight.insert(key);
        true
    }

    fn finish_at(&mut self, ip: &str, port: u16, now: Instant) {
        let key = (ip.to_string(), port);
        self.in_flight.remove(&key);
        if self.last_completed.len() >= self.max_entries {
            self.last_completed
                .retain(|_, &mut done_at| now.duration_since(done_at) < self.cooldown);
        }
        if self.last_completed.len() < self.max_entries {
            self.last_completed.insert(key, now);
        }
    }
}

/// Build an [`InterfaceFilter`] that either pins strictly to `pin_interface`
/// or excludes virtual/container/VM bridges by default.
pub fn build_interface_filter(pin_interface: Option<&str>) -> Result<InterfaceFilter> {
    let addrs = if_addrs::get_if_addrs().context("failed to enumerate network interfaces")?;

    if let Some(pin) = pin_interface {
        let matched: Vec<String> = addrs
            .into_iter()
            .filter(|i| i.name == pin)
            .map(|i| i.ip().to_string())
            .collect();
        if matched.is_empty() {
            anyhow::bail!("pinned interface '{pin}' not found or has no IP addresses");
        }
        return Ok(InterfaceFilter {
            whitelist: Some(matched),
            blacklist: None,
        });
    }

    let ignored: Vec<String> = addrs
        .into_iter()
        .filter(|i| !i.is_loopback() && is_virtual_interface_name(&i.name))
        .map(|i| i.ip().to_string())
        .collect();

    Ok(InterfaceFilter {
        whitelist: None,
        blacklist: if ignored.is_empty() { None } else { Some(ignored) },
    })
}

/// Format an IP/host string safely for use in URLs (brackets bare IPv6 literals).
pub fn format_url_host(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

/// Return reachable non-loopback share URLs matching `pin_interface` (if set).
pub fn local_share_urls(
    protocol: ProtocolType,
    port: u16,
    pin_interface: Option<&str>,
) -> Vec<String> {
    local_share_urls_with_ipv6(protocol, port, pin_interface, true)
}

/// Like [`local_share_urls`], excluding IPv6 addresses when `include_ipv6` is `false`
/// (for hosts where binding `[::]` failed).
pub fn local_share_urls_with_ipv6(
    protocol: ProtocolType,
    port: u16,
    pin_interface: Option<&str>,
    include_ipv6: bool,
) -> Vec<String> {
    let Ok(addrs) = if_addrs::get_if_addrs() else {
        return Vec::new();
    };
    let mut urls = Vec::new();
    for iface in addrs {
        if iface.is_loopback() {
            continue;
        }
        if let Some(pin) = pin_interface
            && iface.name != pin
        {
            continue;
        }
        if pin_interface.is_none() && is_virtual_interface_name(&iface.name) {
            continue;
        }
        if let IpAddr::V6(v6) = iface.ip()
            && (!include_ipv6 || v6.is_unicast_link_local())
        {
            continue;
        }
        let host = format_url_host(&iface.ip().to_string());
        urls.push(format!("{}://{host}:{port}/", protocol.as_str()));
    }
    urls.sort();
    urls.dedup();
    urls
}

fn guess_mime(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase());
    match ext.as_deref() {
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("mp4") => "video/mp4",
        Some("mkv") => "video/x-matroska",
        Some("webm") => "video/webm",
        Some("mp3") => "audio/mpeg",
        Some("flac") => "audio/flac",
        Some("pdf") => "application/pdf",
        Some("txt" | "md" | "rs" | "toml" | "json" | "log") => "text/plain",
        Some("zip") => "application/zip",
        Some("tar") => "application/x-tar",
        Some("gz") => "application/gzip",
        _ => "application/octet-stream",
    }
}

/// Build a Protocol v2.2 [`FileDto`] with SHA-256 checksum and file timestamps.
pub async fn build_file_dto(file_id: String, path: &Path) -> Result<FileDto> {
    let meta = tokio::fs::metadata(path)
        .await
        .with_context(|| format!("failed to stat {}", path.display()))?;
    if !meta.is_file() {
        anyhow::bail!("{} is not a regular file", path.display());
    }
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .context("file has no name")?;
    let sha256 = hash_file_sha256(path)
        .await
        .with_context(|| format!("failed to hash {}", path.display()))?;

    Ok(FileDto {
        id: file_id,
        file_name,
        size: meta.len(),
        file_type: guess_mime(path).to_string(),
        sha256: Some(sha256),
        preview: None,
        metadata: FileMetadata::from_fs_metadata(&meta),
    })
}

fn make_client(
    identity: &DeviceIdentity,
    protocol: ProtocolType,
    expected_fingerprint: Option<String>,
    timeout: Option<Duration>,
) -> Result<LsHttpClientV2> {
    match protocol {
        ProtocolType::Https => Ok(LsHttpClientV2::try_new(
            &identity.private_key_pem,
            &identity.certificate_pem,
            expected_fingerprint,
            timeout,
        )?),
        ProtocolType::Http => Ok(LsHttpClientV2::try_new_without_cert_with_timeout(timeout)?),
    }
}

fn is_https_fallback_eligible(err: &ClientError, expected_fingerprint: Option<&str>) -> bool {
    if expected_fingerprint.is_some() || err.is_tls_cert_error() {
        return false;
    }
    err.is_unreachable()
}

/// Probe a peer over HTTPS (or HTTP), returning `(PeerRecord, mtls_verified)`.
/// Never falls back to HTTP on TLS certificate/pinning errors.
pub async fn probe_peer_verified(
    identity: &DeviceIdentity,
    ip: &str,
    port: u16,
    preferred_protocol: ProtocolType,
    http_fallback: bool,
    timeout: Duration,
    local_port: u16,
) -> Result<(PeerRecord, bool)> {
    let resolved_ip = resolve_scoped_ipv6_host(ip)?;
    let attempts: Vec<ProtocolType> = match (preferred_protocol, http_fallback) {
        (ProtocolType::Https, true) => vec![ProtocolType::Https, ProtocolType::Http],
        (p, _) => vec![p],
    };

    let mut last_err = None;
    for proto in attempts {
        let client = make_client(identity, proto, None, Some(timeout))?;
        let payload = identity.to_register_dto_v2(local_port, proto, false);
        match client.register(proto, &resolved_ip, port, payload).await {
            Ok(res) => {
                let verified = proto == ProtocolType::Https && res.cert_fingerprint.is_some();
                let fp = if proto == ProtocolType::Https {
                    res.cert_fingerprint.or_else(|| {
                        if res.body.fingerprint.is_empty() {
                            None
                        } else {
                            Some(res.body.fingerprint.to_uppercase())
                        }
                    })
                } else {
                    None
                };
                return Ok((
                    PeerRecord {
                        alias: res.body.alias,
                        fingerprint: fp,
                        ip: resolved_ip.clone(),
                        port,
                        protocol: proto,
                        device_model: res.body.device_model,
                        pinned: false,
                        trusted: false,
                        auto_accept: false,
                        save_dir: None,
                        last_seen_unix: now_unix(),
                    },
                    verified,
                ));
            }
            Err(err) => {
                let can_fallback = proto == ProtocolType::Https
                    && http_fallback
                    && is_https_fallback_eligible(&err, None);
                last_err = Some(err);
                if !can_fallback {
                    break;
                }
            }
        }
    }

    Err(anyhow::anyhow!(
        "failed to reach peer {ip}:{port}: {}",
        last_err.map(|e| e.to_string()).unwrap_or_default()
    ))
}

/// Probe a peer over HTTPS (or HTTP), falling back to HTTP if allowed and HTTPS fails.
pub async fn probe_peer(
    identity: &DeviceIdentity,
    ip: &str,
    port: u16,
    preferred_protocol: ProtocolType,
    http_fallback: bool,
    timeout: Duration,
    local_port: u16,
) -> Result<PeerRecord> {
    probe_peer_verified(
        identity,
        ip,
        port,
        preferred_protocol,
        http_fallback,
        timeout,
        local_port,
    )
    .await
    .map(|(rec, _)| rec)
}

/// Run UDP multicast (`224.0.0.167:53317` + IPv6 `ff12::fd3a:e420`) discovery for `duration`,
/// accepting both LocalSend v2.2 HTTP/HTTPS `/api/localsend/v2/register` callbacks and UDP
/// multicast announcements/responses, and saving peers into `store`.
pub async fn discover_peers_v2(
    identity: &DeviceIdentity,
    port: u16,
    protocol: ProtocolType,
    pin_interface: Option<&str>,
    http_fallback: bool,
    duration: Duration,
    store: &mut PeerStore,
) -> Result<Vec<PeerRecord>> {
    let interface_filter = build_interface_filter(pin_interface)?;
    let (event_tx, mut event_rx) = mpsc::channel(64);
    let (stop_tx, stop_rx) = oneshot::channel();

    // Start a temporary local Protocol v2.2 HTTP/HTTPS register listener so standard LocalSend
    // and SFF servers can answer our UDP multicast announcement directly via POST /register.
    // Prefer `port` (so firewalls allowing only 53317/tcp pass replies), falling back to port 0
    // when `port` is already held locally (e.g. by an active `sff serve` or `sff-gui` Receive).
    let (reg_tx, mut reg_rx) = mpsc::channel(64);
    let (stop_reg_tx, stop_reg_rx) = oneshot::channel();
    let tls_opt = match protocol {
        ProtocolType::Https => Some(TlsConfig {
            cert: identity.certificate_pem.clone(),
            private_key: identity.private_key_pem.clone(),
        }),
        ProtocolType::Http => None,
    };
    let try_reg_server = async |bind_port: u16,
                                tx: mpsc::Sender<ServerEventV2>,
                                stop: oneshot::Receiver<()>| {
        start_with_port(
            bind_port,
            tls_opt.clone(),
            identity.to_client_info(),
            None,
            Some(ServerConfigV2 {
                pin: None,
                verify_checksums: true,
                event_tx: tx,
            }),
            WebConfig::default(),
            stop,
        )
        .await
    };

    let (reg_handle, stop_reg_tx_opt, reply_port) = match try_reg_server(port, reg_tx.clone(), stop_reg_rx).await {
        Ok(h) => {
            let p = h.port();
            (Some(h), Some(stop_reg_tx), p)
        }
        Err(_) => {
            let (stop_eph_tx, stop_eph_rx) = oneshot::channel();
            match try_reg_server(0, reg_tx, stop_eph_rx).await {
                Ok(h) => {
                    let p = h.port();
                    (Some(h), Some(stop_eph_tx), p)
                }
                Err(err) => {
                    tracing::debug!(
                        "Could not start temporary discovery register listener ({err:#}); using UDP multicast only"
                    );
                    (None, None, port)
                }
            }
        }
    };

    let mc = start_multicast(
        MulticastConfig {
            group: DEFAULT_MULTICAST_GROUP,
            group_v6: Some(DEFAULT_MULTICAST_GROUP_V6),
            port,
            interface_filter,
            device: identity.to_multicast_device(reply_port, protocol, false),
            event_tx,
        },
        stop_rx,
    )
    .await?;

    let mc_ref = Arc::new(mc);
    let mc_announce = mc_ref.clone();
    let announce_task = tokio::spawn(async move {
        mc_announce.announce().await;
    });

    let (probe_tx, mut probe_rx) = mpsc::channel::<(PeerRecord, bool)>(64);
    let mut probe_tasks = tokio::task::JoinSet::new();
    let probe_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_DISCOVERY_PROBES));
    let mut seen_probes: HashSet<(String, u16)> = HashSet::new();
    let mut found_map: HashMap<String, (PeerRecord, bool)> = HashMap::new();

    let record_peer = |store: &mut PeerStore,
                       found_map: &mut HashMap<String, (PeerRecord, bool)>,
                       rec: PeerRecord,
                       verified: bool| {
        store.upsert_with_verification(rec.clone(), verified);
        let key = rec
            .fingerprint
            .as_deref()
            .filter(|f| !f.is_empty())
            .map(|f| f.to_ascii_uppercase())
            .unwrap_or_else(|| format!("{}:{}", rec.ip, rec.port));
        let replace = match found_map.get(&key) {
            None => true,
            Some((_, prev_verified)) => verified || !*prev_verified,
        };
        if replace {
            found_map.insert(key, (rec, verified));
        }
    };

    let deadline = tokio::time::Instant::now() + duration;
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => break,
            _ = probe_tasks.join_next(), if !probe_tasks.is_empty() => {}
            Some((rec, verified)) = probe_rx.recv() => {
                record_peer(store, &mut found_map, rec, verified);
            }
            Some(srv_evt) = reg_rx.recv() => {
                match srv_evt {
                    ServerEventV2::Register { ip, info, fingerprint_verified } => {
                        if info.fingerprint.eq_ignore_ascii_case(&identity.fingerprint) {
                            continue;
                        }
                        let rec = PeerRecord {
                            alias: info.alias,
                            fingerprint: if info.fingerprint.is_empty() {
                                None
                            } else {
                                Some(info.fingerprint.to_uppercase())
                            },
                            ip: ip.to_string(),
                            port: info.port,
                            protocol: info.protocol,
                            device_model: info.device_model,
                            pinned: false,
                            trusted: false,
                            auto_accept: false,
                            save_dir: None,
                            last_seen_unix: now_unix(),
                        };
                        record_peer(store, &mut found_map, rec, fingerprint_verified);
                    }
                    ServerEventV2::PrepareUpload { decision_tx, .. } => {
                        let _ = decision_tx.send(PrepareUploadDecisionV2::Decline);
                    }
                    _ => {}
                }
            }
            evt = event_rx.recv() => match evt {
                Some(MulticastEvent::Discovered { ip, scope_id, message, .. }) => {
                    if message.fingerprint.eq_ignore_ascii_case(&identity.fingerprint) {
                        continue;
                    }
                    let ip_str = match (ip, scope_id) {
                        (IpAddr::V6(v6), Some(scope)) if v6.is_unicast_link_local() => {
                            format!("{v6}%{scope}")
                        }
                        _ => ip.to_string(),
                    };
                    if seen_probes.len() >= MAX_DISCOVERY_PROBES_PER_SCAN
                        || !seen_probes.insert((ip_str.clone(), message.port))
                    {
                        continue;
                    }
                    let Ok(permit) = probe_limit.clone().try_acquire_owned() else {
                        tracing::debug!(
                            "Discovery probe concurrency cap reached; skipping {ip_str}:{}",
                            message.port
                        );
                        continue;
                    };
                    let id_c = identity.clone();
                    let tx_c = probe_tx.clone();
                    probe_tasks.spawn(async move {
                        let _permit = permit;
                        let pair = match probe_peer_verified(
                            &id_c,
                            &ip_str,
                            message.port,
                            message.protocol,
                            http_fallback,
                            Duration::from_millis(1500),
                            reply_port,
                        )
                        .await
                        {
                            Ok(pair) => pair,
                            Err(_) => (
                                PeerRecord {
                                    alias: message.alias,
                                    fingerprint: if message.fingerprint.is_empty() {
                                        None
                                    } else {
                                        Some(message.fingerprint.to_uppercase())
                                    },
                                    ip: ip_str,
                                    port: message.port,
                                    protocol: message.protocol,
                                    device_model: message.device_model,
                                    pinned: false,
                                    trusted: false,
                                    auto_accept: false,
                                    save_dir: None,
                                    last_seen_unix: now_unix(),
                                },
                                false,
                            ),
                        };
                        let _ = tx_c.send(pair).await;
                    });
                }
                Some(MulticastEvent::SocketsFailed) | None => break,
            }
        }
    }

    let _ = stop_tx.send(());
    announce_task.abort();
    let _ = announce_task.await;
    mc_ref.wait_stopped().await;

    if let Some(tx) = stop_reg_tx_opt {
        let _ = tx.send(());
    }
    if let Some(h) = reg_handle {
        h.wait_stopped().await;
    }

    // Drain any in-flight probes that already completed before cancelling stragglers.
    probe_tasks.abort_all();
    while probe_tasks.join_next().await.is_some() {}
    while let Ok((rec, verified)) = probe_rx.try_recv() {
        record_peer(store, &mut found_map, rec, verified);
    }

    let mut discovered: Vec<PeerRecord> = found_map.into_values().map(|(r, _)| r).collect();
    discovered.sort_by(|a, b| a.alias.cmp(&b.alias).then_with(|| a.ip.cmp(&b.ip)));
    Ok(discovered)
}

/// Format a Protocol v2.2 [`ClientError`] into an actionable user-facing error message,
/// highlighting TLS fingerprint mismatches and receiver rejections (HTTP 401/403/409/429).
pub fn format_v2_client_error(
    stage: &str,
    host: &str,
    port: u16,
    expected_fingerprint: Option<&str>,
    err: &ClientError,
) -> anyhow::Error {
    // Collect deepest cause from the error chain for actionable diagnostics.
    let root_detail = {
        use std::error::Error as StdError;
        let mut last = err.to_string();
        let mut cur: Option<&(dyn StdError + 'static)> = err.source();
        while let Some(src) = cur {
            last = src.to_string();
            cur = src.source();
        }
        last
    };
    if err.is_tls_cert_error() {
        if let Some(fp) = expected_fingerprint {
            return anyhow::anyhow!(
                "TLS fingerprint mismatch for {host}:{port} during {stage} (expected pinned SHA-256 {fp}): refused without HTTP fallback; verify the peer certificate with `sff id` and re-pin if regenerated ({root_detail})"
            );
        }
        return anyhow::anyhow!(
            "TLS certificate verification failed for {host}:{port} during {stage}: {root_detail}"
        );
    }
    if let ClientError::StatusCode(sc) = err {
        return match sc.status {
            401 => anyhow::anyhow!(
                "receiver at {host}:{port} rejected {stage}: PIN required or incorrect (HTTP 401)"
            ),
            403 => anyhow::anyhow!(
                "receiver at {host}:{port} declined or rejected {stage} (HTTP 403): peer may have declined the transfer or does not auto-accept untrusted senders"
            ),
            409 => anyhow::anyhow!(
                "receiver at {host}:{port} is busy with another transfer session during {stage} (HTTP 409): retry once the active transfer finishes"
            ),
            429 => anyhow::anyhow!(
                "receiver at {host}:{port} rate-limited requests during {stage} (HTTP 429): wait and retry"
            ),
            code => anyhow::anyhow!(
                "receiver at {host}:{port} rejected {stage} with HTTP {code}: {err}"
            ),
        };
    }
    if stage == "connect/register" {
        anyhow::anyhow!("could not connect to {host}:{port} ({stage}): {root_detail}")
    } else {
        anyhow::anyhow!("{stage} failed for {host}:{port}: {root_detail}")
    }
}

#[derive(Debug, Clone)]
pub struct SendOutcome {
    pub protocol_used: ProtocolType,
    pub peer_fingerprint: Option<String>,
    pub files_sent: usize,
    pub skipped_files: usize,
    pub sent_paths: Vec<PathBuf>,
    pub total_bytes: u64,
    /// Upload-only average throughput in bytes/sec (excludes pre-hashing and handshake overhead).
    pub average_bps: f64,
    /// Full end-to-end throughput in bytes/sec (includes hashing, handshake, and upload).
    pub end_to_end_bps: f64,
}

#[derive(Debug, Clone)]
pub struct SendOptions {
    pub ip: String,
    pub port: u16,
    pub protocol: ProtocolType,
    pub http_fallback: bool,
    pub expected_fingerprint: Option<String>,
    pub pin: Option<String>,
    pub local_port: u16,
    pub interface: Option<String>,
}

/// Send one or more files over LocalSend Protocol v2.2 with TLS fingerprint pinning
/// and optional HTTP fallback.
pub async fn send_files_v2(
    identity: &DeviceIdentity,
    opts: SendOptions,
    paths: &[PathBuf],
    on_progress: impl Fn(u64, u64, f64, Option<f64>) + Send + Sync + 'static,
) -> Result<SendOutcome> {
    if paths.is_empty() {
        anyhow::bail!("no files provided to send");
    }
    let overall_start = std::time::Instant::now();

    let mut files_map = HashMap::with_capacity(paths.len());
    let mut path_by_id = HashMap::with_capacity(paths.len());
    if paths.len() == 1 {
        let path = &paths[0];
        let id = uuid::Uuid::new_v4().to_string();
        let dto = build_file_dto(id.clone(), path).await?;
        path_by_id.insert(id.clone(), path.clone());
        files_map.insert(id, dto);
    } else {
        // Bounded concurrent pre-hashing across up to 4 workers keeps memory bounded
        // while utilizing multi-core SHA-256 hardware acceleration on multi-file v2.2 batches.
        let hash_sem = Arc::new(Semaphore::new(4));
        let mut hash_tasks = tokio::task::JoinSet::new();
        for path in paths {
            let sem = hash_sem.clone();
            let path_owned = path.clone();
            let id = uuid::Uuid::new_v4().to_string();
            hash_tasks.spawn(async move {
                let _permit = sem.acquire_owned().await.expect("semaphore open");
                let dto = build_file_dto(id.clone(), &path_owned).await?;
                Ok::<(String, PathBuf, FileDto), anyhow::Error>((id, path_owned, dto))
            });
        }
        while let Some(res) = hash_tasks.join_next().await {
            match res {
                Ok(Ok((id, path_owned, dto))) => {
                    path_by_id.insert(id.clone(), path_owned);
                    files_map.insert(id, dto);
                }
                Ok(Err(err)) => {
                    hash_tasks.abort_all();
                    while hash_tasks.join_next().await.is_some() {}
                    return Err(err);
                }
                Err(join_err) => {
                    hash_tasks.abort_all();
                    while hash_tasks.join_next().await.is_some() {}
                    return Err(join_err.into());
                }
            }
        }
    }

    if opts.expected_fingerprint.is_some() && opts.protocol == ProtocolType::Http {
        anyhow::bail!("refusing plaintext HTTP send when a peer fingerprint is pinned");
    }

    let resolved_ip = resolve_scoped_ipv6_host(&opts.ip)?;

    // Never allow silent HTTPS -> HTTP downgrade when a peer fingerprint is pinned.
    let allow_http_fallback = opts.http_fallback && opts.expected_fingerprint.is_none();
    let attempts: Vec<ProtocolType> = match (opts.protocol, allow_http_fallback) {
        (ProtocolType::Https, true) => vec![ProtocolType::Https, ProtocolType::Http],
        (p, _) => vec![p],
    };

    let mut chosen_proto = opts.protocol;
    let mut public_key = None;
    let mut peer_fp = opts.expected_fingerprint.clone();
    let mut last_err = None;

    for proto in attempts {
        let client = make_client(
            identity,
            proto,
            if proto == ProtocolType::Https {
                opts.expected_fingerprint.clone()
            } else {
                None
            },
            Some(Duration::from_secs(10)),
        )?;
        let reg = identity.to_register_dto_v2(opts.local_port, proto, false);
        match client.register(proto, &resolved_ip, opts.port, reg).await {
            Ok(res) => {
                chosen_proto = proto;
                public_key = res.public_key;
                if proto == ProtocolType::Http {
                    peer_fp = None;
                } else if let Some(fp) = res.cert_fingerprint {
                    peer_fp = Some(fp);
                }
                last_err = None;
                break;
            }
            Err(err) => {
                let can_fallback = proto == ProtocolType::Https
                    && allow_http_fallback
                    && is_https_fallback_eligible(&err, opts.expected_fingerprint.as_deref());
                last_err = Some(err);
                if !can_fallback {
                    break;
                }
            }
        }
    }

    if let Some(err) = last_err {
        return Err(format_v2_client_error(
            "connect/register",
            &opts.ip,
            opts.port,
            opts.expected_fingerprint.as_deref(),
            &err,
        ));
    }

    // Use a pinned client without a short global timeout for the upload body.
    let client = make_client(
        identity,
        chosen_proto,
        if chosen_proto == ProtocolType::Https {
            peer_fp.clone()
        } else {
            None
        },
        None,
    )?;

    let cancel = CancellationToken::new();
    let info: RegisterDtoV2 = identity.to_register_dto_v2(opts.local_port, chosen_proto, false);
    let prep = client
        .prepare_upload(
            chosen_proto,
            &resolved_ip,
            opts.port,
            public_key.clone(),
            PrepareUploadRequestDtoV2 {
                info,
                files: files_map.clone(),
            },
            opts.pin.as_deref(),
            cancel.clone(),
        )
        .await
        .map_err(|e| {
            format_v2_client_error(
                "prepare-upload",
                &opts.ip,
                opts.port,
                peer_fp.as_deref(),
                &e,
            )
        })?;

    if prep.status_code == 204 || prep.response.is_none() {
        return Ok(SendOutcome {
            protocol_used: chosen_proto,
            peer_fingerprint: peer_fp,
            files_sent: 0,
            skipped_files: paths.len(),
            sent_paths: Vec::new(),
            total_bytes: 0,
            average_bps: 0.0,
            end_to_end_bps: 0.0,
        });
    }

    let prep_resp = prep.response.unwrap();
    let offered_count = files_map.len();
    // Measure progress and ETA strictly over the accepted files (excluding SkipIdentical files).
    let accepted_total_bytes: u64 = prep_resp
        .files
        .keys()
        .filter_map(|id| files_map.get(id))
        .map(|f| f.size)
        .sum();
    let stats = Arc::new(StdMutex::new(TransferStats::new(
        accepted_total_bytes,
        opts.interface.clone(),
    )));
    let last_emit = Arc::new(StdMutex::new(None::<std::time::Instant>));
    let on_progress = Arc::new(on_progress);
    let mut completed_bytes = 0u64;
    let mut files_sent = 0usize;
    let mut sent_paths = Vec::with_capacity(prep_resp.files.len());

    let ls_client = LsHttpClient::V2(client);
    for (file_id, token) in prep_resp.files {
        let Some(path) = path_by_id.get(&file_id) else {
            continue;
        };
        let file_size = files_map.get(&file_id).map(|f| f.size).unwrap_or(0);
        let stats_cb = stats.clone();
        let last_emit_cb = last_emit.clone();
        let prog_cb = on_progress.clone();
        let base_done = completed_bytes;
        ls_client
            .upload(
                chosen_proto,
                &resolved_ip,
                opts.port,
                public_key.clone(),
                &prep_resp.session_id,
                &file_id,
                &token,
                FileContent::Path(path.clone()),
                move |sent| {
                    let overall = base_done.saturating_add(sent);
                    let snap = {
                        let mut st = stats_cb.lock().unwrap();
                        st.record(overall);
                        st.snapshot()
                    };
                    let should_emit = {
                        let mut guard = last_emit_cb.lock().unwrap();
                        let now = std::time::Instant::now();
                        if overall >= snap.bytes_total
                            || guard
                                .is_none_or(|prev| now.duration_since(prev) >= Duration::from_millis(50))
                        {
                            *guard = Some(now);
                            true
                        } else {
                            false
                        }
                    };
                    if should_emit {
                        prog_cb(overall, snap.bytes_total, snap.instant_bps, snap.eta_seconds);
                    }
                },
                cancel.clone(),
            )
            .await
            .map_err(|e| {
                format_v2_client_error("upload", &opts.ip, opts.port, peer_fp.as_deref(), &e)
            })?;
        completed_bytes = completed_bytes.saturating_add(file_size);
        files_sent += 1;
        sent_paths.push(path.clone());
    }

    let final_snap = stats.lock().unwrap().snapshot();
    let total_elapsed = overall_start.elapsed().as_secs_f64();
    let end_to_end_bps = if total_elapsed > 0.0 {
        completed_bytes as f64 / total_elapsed
    } else {
        final_snap.average_bps
    };
    on_progress(
        completed_bytes,
        accepted_total_bytes,
        final_snap.average_bps,
        Some(0.0),
    );
    Ok(SendOutcome {
        protocol_used: chosen_proto,
        peer_fingerprint: peer_fp,
        files_sent,
        skipped_files: offered_count.saturating_sub(files_sent),
        sent_paths,
        total_bytes: completed_bytes,
        average_bps: final_snap.average_bps,
        end_to_end_bps,
    })
}

pub struct ReceiveServerOptions {
    pub port: u16,
    pub protocol: ProtocolType,
    pub pin_interface: Option<String>,
    pub save_dir: PathBuf,
    pub pin: Option<String>,
    pub enable_multicast: bool,
    pub auto_accept: bool,
    pub conflict_policy: ConflictPolicy,
}

#[derive(Debug, Clone)]
pub struct ReceivedFile {
    pub session_id: String,
    pub sender_alias: String,
    pub file_name: String,
    pub path: PathBuf,
    pub bytes: u64,
    pub average_bps: f64,
    pub blake3_hex: String,
}

pub struct RunningReceiveServer {
    pub handle: ServerHandle,
    pub multicast: Option<Arc<MulticastHandle>>,
    pub port: u16,
    pub protocol: ProtocolType,
    stop_http_tx: Option<oneshot::Sender<()>>,
    stop_mc_tx: Option<oneshot::Sender<()>>,
    mc_task: Option<tokio::task::JoinHandle<()>>,
    event_task: Option<tokio::task::JoinHandle<()>>,
    failure_rx: Option<oneshot::Receiver<String>>,
}

impl RunningReceiveServer {
    /// Whether the IPv6 wildcard listener bound successfully.
    pub fn is_ipv6_bound(&self) -> bool {
        self.handle.is_ipv6_bound()
    }

    /// Take the one-shot receiver notified if the underlying HTTP/HTTPS listener fails.
    pub fn take_failure_rx(&mut self) -> Option<oneshot::Receiver<String>> {
        self.failure_rx.take()
    }

    pub async fn stop(mut self) {
        if let Some(tx) = self.stop_mc_tx.take() {
            let _ = tx.send(());
        }
        if let Some(tx) = self.stop_http_tx.take() {
            let _ = tx.send(());
        }
        if let Some(mc) = self.multicast.take() {
            mc.wait_stopped().await;
        }
        if let Some(task) = self.mc_task.take() {
            task.abort();
            let _ = task.await;
        }
        self.handle.wait_stopped().await;
        drop(self.handle);
        if let Some(task) = self.event_task.take() {
            let _ = task.await;
        }
    }
}

/// Default interactive approval prompt timeout before auto-declining so unanswered
/// GUI prompts cannot hold the single Protocol v2.2 upload session slot open indefinitely.
pub const DEFAULT_APPROVAL_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug)]
pub struct IncomingTransferPrompt {
    pub session_id: String,
    pub sender_alias: String,
    pub sender_ip: String,
    pub sender_fingerprint: Option<String>,
    pub sender_verified: bool,
    pub protocol: ProtocolType,
    pub file_names: Vec<String>,
    pub total_bytes: u64,
    pub respond_tx: oneshot::Sender<bool>,
    /// Cancelled when the prompt times out or the sender aborts (`PrepareUploadAborted`),
    /// signalling the GUI to auto-dismiss the modal dialog.
    pub cancel: CancellationToken,
}

/// Start a dual-stack Protocol v2.2 receive server (with optional UDP multicast)
/// that stages incoming uploads to `.sff.part`, verifies SHA-256 + computes BLAKE3,
/// and atomically renames into `save_dir`.
pub async fn start_receive_server(
    identity: Arc<DeviceIdentity>,
    opts: ReceiveServerOptions,
    peer_store: Option<Arc<Mutex<PeerStore>>>,
    received_tx: Option<mpsc::Sender<ReceivedFile>>,
) -> Result<RunningReceiveServer> {
    start_receive_server_with_approval_and_timeout(
        identity,
        opts,
        peer_store,
        received_tx,
        None,
        DEFAULT_APPROVAL_TIMEOUT,
    )
    .await
}

/// Like [`start_receive_server`], with an optional interactive approval channel for
/// untrusted senders when `auto_accept` is `false` (using [`DEFAULT_APPROVAL_TIMEOUT`]).
pub async fn start_receive_server_with_approval(
    identity: Arc<DeviceIdentity>,
    opts: ReceiveServerOptions,
    peer_store: Option<Arc<Mutex<PeerStore>>>,
    received_tx: Option<mpsc::Sender<ReceivedFile>>,
    approval_tx: Option<mpsc::Sender<IncomingTransferPrompt>>,
) -> Result<RunningReceiveServer> {
    start_receive_server_with_approval_and_timeout(
        identity,
        opts,
        peer_store,
        received_tx,
        approval_tx,
        DEFAULT_APPROVAL_TIMEOUT,
    )
    .await
}

/// Like [`start_receive_server_with_approval`] with an explicit interactive approval timeout.
pub async fn start_receive_server_with_approval_and_timeout(
    identity: Arc<DeviceIdentity>,
    opts: ReceiveServerOptions,
    peer_store: Option<Arc<Mutex<PeerStore>>>,
    received_tx: Option<mpsc::Sender<ReceivedFile>>,
    approval_tx: Option<mpsc::Sender<IncomingTransferPrompt>>,
    approval_timeout: Duration,
) -> Result<RunningReceiveServer> {
    start_receive_server_full(
        identity,
        opts,
        crate::identity::DEFAULT_PORT,
        peer_store,
        received_tx,
        approval_tx,
        approval_timeout,
    )
    .await
}

/// Full receive server starter allowing an explicit UDP multicast discovery port
/// (defaults to `53317` via [`start_receive_server_with_approval_and_timeout`], while
/// advertising the HTTP server's actual bound port in the LocalSend v2.2 payload).
pub async fn start_receive_server_full(
    identity: Arc<DeviceIdentity>,
    opts: ReceiveServerOptions,
    multicast_port: u16,
    peer_store: Option<Arc<Mutex<PeerStore>>>,
    received_tx: Option<mpsc::Sender<ReceivedFile>>,
    approval_tx: Option<mpsc::Sender<IncomingTransferPrompt>>,
    approval_timeout: Duration,
) -> Result<RunningReceiveServer> {
    tokio::fs::create_dir_all(&opts.save_dir)
        .await
        .with_context(|| format!("failed to create save dir {}", opts.save_dir.display()))?;

    let tls = match opts.protocol {
        ProtocolType::Https => Some(TlsConfig {
            cert: identity.certificate_pem.clone(),
            private_key: identity.private_key_pem.clone(),
        }),
        ProtocolType::Http => None,
    };

    let (event_tx, mut event_rx) = mpsc::channel(64);
    let (stop_http_tx, stop_http_rx) = oneshot::channel();

    let handle = start_with_port(
        opts.port,
        tls,
        identity.to_client_info(),
        None,
        Some(ServerConfigV2 {
            pin: opts.pin.clone(),
            verify_checksums: true,
            event_tx,
        }),
        WebConfig::default(),
        stop_http_rx,
    )
    .await?;
    let bound_port = handle.port();

    let (multicast, stop_mc_tx, mc_task) = if opts.enable_multicast {
        let interface_filter = build_interface_filter(opts.pin_interface.as_deref())?;
        let (mc_tx, mut mc_rx) = mpsc::channel(64);
        let (stop_mc_tx, stop_mc_rx) = oneshot::channel();
        match start_multicast(
            MulticastConfig {
                group: DEFAULT_MULTICAST_GROUP,
                group_v6: Some(DEFAULT_MULTICAST_GROUP_V6),
                port: multicast_port,
                interface_filter,
                device: identity.to_multicast_device(bound_port, opts.protocol, false),
                event_tx: mc_tx,
            },
            stop_mc_rx,
        )
        .await
        {
            Ok(mc) => {
                let mc = Arc::new(mc);
                let mc_startup = mc.clone();
                let mc_id = identity.clone();
                let mc_store = peer_store.clone();
                let mc_reply = mc.clone();
                let mc_task = tokio::spawn(async move {
                    let mut probe_tasks = tokio::task::JoinSet::new();
                    let probe_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_DISCOVERY_PROBES));
                    let dedup = Arc::new(StdMutex::new(ProbeDeduplicator::new(
                        RECEIVE_PROBE_COOLDOWN,
                        MAX_PROBE_DEDUP_ENTRIES,
                    )));

                    // Announce this server on startup so existing LAN peers discover it immediately.
                    probe_tasks.spawn(async move {
                        mc_startup.announce().await;
                    });

                    loop {
                        tokio::select! {
                            _ = probe_tasks.join_next(), if !probe_tasks.is_empty() => {}
                            evt = mc_rx.recv() => {
                                let Some(evt) = evt else { break; };
                                if let MulticastEvent::Discovered {
                                    ip,
                                    scope_id,
                                    message,
                                    announce,
                                } = evt
                                {
                                    if message.fingerprint.eq_ignore_ascii_case(&mc_id.fingerprint) {
                                        continue;
                                    }
                                    let ip_str = match (ip, scope_id) {
                                        (IpAddr::V6(v6), Some(scope)) if v6.is_unicast_link_local() => {
                                            format!("{v6}%{scope}")
                                        }
                                        _ => ip.to_string(),
                                    };
                                    let allowed = dedup
                                        .lock()
                                        .unwrap()
                                        .try_begin_at(ip_str.clone(), message.port, Instant::now());
                                    if !allowed {
                                        continue;
                                    }
                                    let Ok(permit) = probe_limit.clone().try_acquire_owned() else {
                                        dedup
                                            .lock()
                                            .unwrap()
                                            .finish_at(&ip_str, message.port, Instant::now());
                                        tracing::debug!(
                                            "Receive multicast probe concurrency cap reached; dropping {ip_str}:{}",
                                            message.port
                                        );
                                        continue;
                                    };
                                    let id_c = mc_id.clone();
                                    let store_c = mc_store.clone();
                                    let reply_c = mc_reply.clone();
                                    let dedup_c = dedup.clone();
                                    probe_tasks.spawn(async move {
                                        let _permit = permit;
                                        match probe_peer_verified(
                                            &id_c,
                                            &ip_str,
                                            message.port,
                                            message.protocol,
                                            false,
                                            Duration::from_secs(2),
                                            bound_port,
                                        )
                                        .await
                                        {
                                            Ok((rec, verified)) => {
                                                tracing::info!(
                                                    "Discovered peer {} ({}:{})",
                                                    rec.alias,
                                                    rec.ip,
                                                    rec.port
                                                );
                                                if let Some(store) = &store_c {
                                                    let snap = {
                                                        let mut guard = store.lock().await;
                                                        guard.upsert_with_verification(rec, verified);
                                                        guard.snapshot_for_save().ok().flatten()
                                                    };
                                                    let _ = PeerStore::persist_snapshot(snap).await;
                                                }
                                            }
                                            Err(_) if announce => {
                                                // LocalSend v2.2 UDP fallback: when HTTP /register to the
                                                // announcer fails (e.g. CLI discoverer without an open TCP
                                                // port or strict inbound firewall), send a one-shot
                                                // `announce: false` UDP multicast response.
                                                reply_c.respond().await;
                                            }
                                            Err(_) => {}
                                        }
                                        dedup_c
                                            .lock()
                                            .unwrap()
                                            .finish_at(&ip_str, message.port, Instant::now());
                                    });
                                }
                            }
                        }
                    }

                    probe_tasks.abort_all();
                    while probe_tasks.join_next().await.is_some() {}
                });
                (Some(mc), Some(stop_mc_tx), Some(mc_task))
            }
            Err(err) => {
                tracing::warn!("Multicast unavailable ({err:#}); HTTP/HTTPS server still active");
                (None, None, None)
            }
        }
    } else {
        (None, None, None)
    };

    let save_dir = opts.save_dir.clone();
    let auto_accept = opts.auto_accept;
    let conflict_policy = opts.conflict_policy;
    let iface_label = opts.pin_interface.clone();
    let server_protocol = opts.protocol;
    let (failure_tx, failure_rx) = oneshot::channel::<String>();

    let event_task = tokio::spawn(async move {
        let mut failure_tx = Some(failure_tx);
        let planned_dests: Arc<Mutex<HashMap<(String, String), PathBuf>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let session_senders: Arc<Mutex<HashMap<String, String>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let pending_approvals: Arc<Mutex<HashMap<String, CancellationToken>>> =
            Arc::new(Mutex::new(HashMap::new()));

        async fn allocate_batch_destinations(
            planned_dests: &Arc<Mutex<HashMap<(String, String), PathBuf>>>,
            session_id: &str,
            dest_dir: &Path,
            files: &HashMap<String, FileDto>,
            conflict_policy: ConflictPolicy,
        ) -> (HashSet<String>, usize) {
            let _ = tokio::fs::create_dir_all(dest_dir).await;
            let mut accepted_ids = HashSet::new();
            let mut skipped = 0usize;

            // Deterministic order prevents nondeterministic suffix assignment on collisions.
            let mut ordered: Vec<(&String, &FileDto)> = files.iter().collect();
            ordered.sort_by(|(id_a, fa), (id_b, fb)| {
                fa.file_name.cmp(&fb.file_name).then_with(|| id_a.cmp(id_b))
            });

            let mut guard = planned_dests.lock().await;
            let mut reserved: HashSet<PathBuf> = HashSet::new();
            for existing_dest in guard.values() {
                reserved.insert(existing_dest.clone());
                reserved.insert(part_path_for(existing_dest));
            }

            for (file_id, file) in ordered {
                let safe_name = sanitize(&file.file_name, Rules::Windows);
                let candidate = dest_dir.join(&safe_name);
                match resolve_destination_with_reserved(
                    &candidate,
                    file.sha256.as_deref(),
                    Some(file.size),
                    conflict_policy,
                    &reserved,
                )
                .await
                {
                    Ok(DestinationDecision::SkipIdentical { .. }) => {
                        skipped += 1;
                        tracing::info!(
                            "Skipping identical file in session {session_id} (matched existing content)"
                        );
                    }
                    Ok(DestinationDecision::WriteTo(final_dest)) => {
                        reserved.insert(final_dest.clone());
                        reserved.insert(part_path_for(&final_dest));
                        guard.insert((session_id.to_string(), file_id.clone()), final_dest);
                        accepted_ids.insert(file_id.clone());
                    }
                    Err(err) => {
                        tracing::warn!(
                            "Failed to resolve destination path (error kind: {:?})",
                            err.kind()
                        );
                    }
                }
            }
            (accepted_ids, skipped)
        }

        while let Some(evt) = event_rx.recv().await {
            match evt {
                ServerEventV2::Register {
                    ip,
                    info,
                    fingerprint_verified,
                } => {
                    tracing::info!("Register from {} ({ip}:{})", info.alias, info.port);
                    if let Some(store) = &peer_store {
                        let snap = {
                            let mut guard = store.lock().await;
                            guard.upsert_with_verification(
                                PeerRecord {
                                    alias: info.alias,
                                    fingerprint: if info.fingerprint.is_empty() {
                                        None
                                    } else {
                                        Some(info.fingerprint.to_uppercase())
                                    },
                                    ip: ip.to_string(),
                                    port: info.port,
                                    protocol: info.protocol,
                                    device_model: info.device_model,
                                    pinned: false,
                                    trusted: false,
                                    auto_accept: false,
                                    save_dir: None,
                                    last_seen_unix: now_unix(),
                                },
                                fingerprint_verified,
                            );
                            guard.snapshot_for_save().ok().flatten()
                        };
                        let _ = PeerStore::persist_snapshot(snap).await;
                    }
                }
                ServerEventV2::PrepareUpload {
                    session_id,
                    ip,
                    info,
                    sender_fingerprint,
                    sender_fingerprint_verified,
                    files,
                    decision_tx,
                    ..
                } => {
                    // Only cryptographically verified mTLS fingerprints may trigger
                    // trusted auto-accept or per-device save folders.
                    let verified_fp = if sender_fingerprint_verified {
                        sender_fingerprint.as_deref()
                    } else {
                        None
                    };
                    let (allowed, dest_dir) = if let Some(store) = &peer_store {
                        let guard = store.lock().await;
                        let allowed = guard.should_auto_accept(verified_fp, auto_accept);
                        let dir = guard.save_dir_for(verified_fp, &save_dir);
                        (allowed, dir)
                    } else {
                        (auto_accept, save_dir.clone())
                    };

                    if !allowed {
                        if let Some(prompt_tx) = approval_tx.clone() {
                            let planned = planned_dests.clone();
                            let senders = session_senders.clone();
                            let pending = pending_approvals.clone();
                            let dest_dir_owned = dest_dir.clone();
                            let sender_alias = info.alias.clone();
                            let sender_ip = ip.to_string();
                            let sender_fp = if sender_fingerprint_verified {
                                sender_fingerprint.clone()
                            } else {
                                None
                            };
                            let mut file_names: Vec<String> =
                                files.values().map(|f| f.file_name.clone()).collect();
                            file_names.sort();
                            let total_bytes: u64 = files.values().map(|f| f.size).sum();
                            let prompt_cancel = CancellationToken::new();
                            pending
                                .lock()
                                .await
                                .insert(session_id.clone(), prompt_cancel.clone());

                            tokio::spawn(async move {
                                let (respond_tx, respond_rx) = oneshot::channel();
                                let prompt = IncomingTransferPrompt {
                                    session_id: session_id.clone(),
                                    sender_alias: sender_alias.clone(),
                                    sender_ip: sender_ip.clone(),
                                    sender_fingerprint: sender_fp,
                                    sender_verified: sender_fingerprint_verified,
                                    protocol: server_protocol,
                                    file_names,
                                    total_bytes,
                                    respond_tx,
                                    cancel: prompt_cancel.clone(),
                                };
                                if prompt_tx.send(prompt).await.is_err() {
                                    pending.lock().await.remove(&session_id);
                                    let _ = decision_tx.send(PrepareUploadDecisionV2::Decline);
                                    return;
                                }

                                let accepted = tokio::select! {
                                    res = respond_rx => res.unwrap_or(false),
                                    _ = prompt_cancel.cancelled() => {
                                        tracing::info!(
                                            "Approval prompt cancelled for aborted session {session_id}"
                                        );
                                        false
                                    }
                                    _ = tokio::time::sleep(approval_timeout) => {
                                        tracing::warn!(
                                            "Approval prompt timed out after {:?} for session {session_id}; auto-declining",
                                            approval_timeout
                                        );
                                        prompt_cancel.cancel();
                                        false
                                    }
                                };
                                pending.lock().await.remove(&session_id);

                                if !accepted {
                                    tracing::info!(
                                        "Declined session {session_id} from {sender_alias} ({sender_ip})"
                                    );
                                    let _ = decision_tx.send(PrepareUploadDecisionV2::Decline);
                                    return;
                                }

                                let (accepted_ids, skipped) = allocate_batch_destinations(
                                    &planned,
                                    &session_id,
                                    &dest_dir_owned,
                                    &files,
                                    conflict_policy,
                                )
                                .await;
                                senders
                                    .lock()
                                    .await
                                    .insert(session_id.clone(), sender_alias.clone());
                                tracing::info!(
                                    "User accepted session {session_id} from {sender_alias} ({sender_ip}) (accept={}, skip_identical={skipped})",
                                    accepted_ids.len()
                                );
                                let _ =
                                    decision_tx.send(PrepareUploadDecisionV2::Accept(accepted_ids));
                            });
                            continue;
                        }

                        tracing::info!(
                            "Declining session {session_id} from {} ({ip}) — not trusted/auto-accept (pass --yes or trust peer)",
                            info.alias
                        );
                        let _ = decision_tx.send(PrepareUploadDecisionV2::Decline);
                        continue;
                    }

                    let (accepted_ids, skipped) = allocate_batch_destinations(
                        &planned_dests,
                        &session_id,
                        &dest_dir,
                        &files,
                        conflict_policy,
                    )
                    .await;
                    session_senders
                        .lock()
                        .await
                        .insert(session_id.clone(), info.alias.clone());

                    tracing::info!(
                        "Accepting session {session_id} from {} ({ip}) (accept={}, skip_identical={skipped})",
                        info.alias,
                        accepted_ids.len()
                    );
                    let _ = decision_tx.send(PrepareUploadDecisionV2::Accept(accepted_ids));
                }
                ServerEventV2::FileUpload {
                    session_id,
                    file_id,
                    file,
                    target_tx,
                    ..
                } => {
                    let safe_name = sanitize(&file.file_name, Rules::Windows);
                    // Preserve planned destination across upload retries until SessionEnd/Abort.
                    let final_dest = planned_dests
                        .lock()
                        .await
                        .get(&(session_id.clone(), file_id))
                        .cloned()
                        .unwrap_or_else(|| save_dir.join(&safe_name));
                    let part_path = part_path_for(&final_dest);
                    let (result_tx, result_rx) = oneshot::channel();
                    let (prog_tx, mut prog_rx) = mpsc::channel(16);

                    if target_tx
                        .send(FileUploadTarget::Path {
                            path: part_path.clone(),
                            result_tx,
                            progress_tx: Some(prog_tx),
                        })
                        .is_err()
                    {
                        continue;
                    }

                    let tx_out = received_tx.clone();
                    let sender_alias = session_senders
                        .lock()
                        .await
                        .get(&session_id)
                        .cloned()
                        .unwrap_or_else(|| "LAN peer".to_string());
                    let file_name = final_dest
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or(safe_name);
                    let expected_size = file.size;
                    let iface_name = iface_label.clone();
                    tokio::spawn(async move {
                        let stats = Arc::new(StdMutex::new(TransferStats::new(
                            expected_size,
                            iface_name,
                        )));
                        let stats_prog = stats.clone();
                        let prog_task = tokio::spawn(async move {
                            while let Some(written) = prog_rx.recv().await {
                                stats_prog.lock().unwrap().record(written);
                            }
                        });

                        match result_rx.await {
                            Ok(Ok(())) => {
                                let _ = prog_task.await;
                                if let Err(err) = finalize_part(&part_path, &final_dest).await {
                                    tracing::error!(
                                        "Failed to finalize received file (error kind: {:?})",
                                        err.kind()
                                    );
                                    return;
                                }
                                let snap = stats.lock().unwrap().snapshot();
                                let blake3_hex = hash_file_blake3(&final_dest)
                                    .await
                                    .map(|d| d.blake3_hex)
                                    .unwrap_or_default();
                                let short_b3: String = blake3_hex.chars().take(12).collect();
                                tracing::info!(
                                    "Saved received file for session {session_id} ({}, blake3={short_b3})",
                                    snap.summary_line(),
                                );
                                if let Some(tx) = tx_out {
                                    let _ = tx
                                        .send(ReceivedFile {
                                            session_id,
                                            sender_alias,
                                            file_name,
                                            path: final_dest,
                                            bytes: expected_size,
                                            average_bps: snap.average_bps,
                                            blake3_hex,
                                        })
                                        .await;
                                }
                            }
                            Ok(Err(err)) => {
                                prog_task.abort();
                                tracing::warn!("Upload failed: {err}");
                                let _ = tokio::fs::remove_file(&part_path).await;
                            }
                            Err(_) => {
                                prog_task.abort();
                                let _ = tokio::fs::remove_file(&part_path).await;
                            }
                        }
                    });
                }
                ServerEventV2::PrepareUploadAborted { session_id } => {
                    if let Some(cancel) = pending_approvals.lock().await.remove(&session_id) {
                        cancel.cancel();
                    }
                    session_senders.lock().await.remove(&session_id);
                    planned_dests
                        .lock()
                        .await
                        .retain(|(sid, _), _| sid != &session_id);
                    tracing::info!("Prepare-upload aborted for session {session_id}");
                }
                ServerEventV2::SessionEnd { session_id, reason } => {
                    if let Some(cancel) = pending_approvals.lock().await.remove(&session_id) {
                        cancel.cancel();
                    }
                    session_senders.lock().await.remove(&session_id);
                    planned_dests
                        .lock()
                        .await
                        .retain(|(sid, _), _| sid != &session_id);
                    if reason != SessionEndReasonV2::Finished {
                        tracing::warn!("Session {session_id} ended: {reason:?}");
                    }
                }
                ServerEventV2::ListenerFailed { error } => {
                    tracing::error!("Listener failed: {error}");
                    if let Some(tx) = failure_tx.take() {
                        let _ = tx.send(error);
                    }
                    break;
                }
                _ => {}
            }
        }
    });

    Ok(RunningReceiveServer {
        handle,
        multicast,
        port: bound_port,
        protocol: opts.protocol,
        stop_http_tx: Some(stop_http_tx),
        stop_mc_tx,
        mc_task,
        event_task: Some(event_task),
        failure_rx: Some(failure_rx),
    })
}

pub struct RunningShareServer {
    pub handle: ServerHandle,
    pub port: u16,
    pub protocol: ProtocolType,
    pub urls: Vec<String>,
    stop_tx: Option<oneshot::Sender<()>>,
    event_task: Option<tokio::task::JoinHandle<()>>,
}

impl RunningShareServer {
    pub async fn stop(mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
        self.handle.wait_stopped().await;
        drop(self.handle);
        if let Some(task) = self.event_task.take() {
            let _ = task.await;
        }
    }
}

/// Start a Protocol v2.2 reverse-transfer (browser download) server offering `paths`.
pub async fn start_share_server(
    identity: Arc<DeviceIdentity>,
    paths: &[PathBuf],
    port: u16,
    protocol: ProtocolType,
    pin_interface: Option<&str>,
    pin: Option<String>,
) -> Result<RunningShareServer> {
    if paths.is_empty() {
        anyhow::bail!("no files provided to share");
    }

    let mut files = HashMap::new();
    let mut path_map = HashMap::new();
    for path in paths {
        let id = uuid::Uuid::new_v4().to_string();
        let dto = build_file_dto(id.clone(), path).await?;
        path_map.insert(id.clone(), path.clone());
        files.insert(id, dto);
    }

    let tls = match protocol {
        ProtocolType::Https => Some(TlsConfig {
            cert: identity.certificate_pem.clone(),
            private_key: identity.private_key_pem.clone(),
        }),
        ProtocolType::Http => None,
    };

    let (dl_tx, mut dl_rx) = mpsc::channel(64);
    let (stop_tx, stop_rx) = oneshot::channel();

    let handle = start_with_port(
        port,
        tls,
        identity.to_client_info(),
        None,
        None,
        WebConfig {
            mode: WebMode::Download(WebDownloadConfig {
                files,
                pin,
                event_tx: dl_tx,
            }),
            i18n: WebI18n::default(),
            pages: WebPages::default(),
        },
        stop_rx,
    )
    .await?;

    let bound_port = handle.port();
    let urls = local_share_urls_with_ipv6(protocol, bound_port, pin_interface, handle.is_ipv6_bound());

    let event_task = tokio::spawn(async move {
        while let Some(evt) = dl_rx.recv().await {
            match evt {
                WebDownloadEvent::PrepareDownload {
                    ip,
                    session_id,
                    decision_tx,
                    ..
                } => {
                    tracing::info!("Browser download accepted for {ip} (session {session_id})");
                    let _ = decision_tx.send(true);
                }
                WebDownloadEvent::FileDownload {
                    file_id,
                    file,
                    content_tx,
                    ..
                } => {
                    if let Some(path) = path_map.get(&file_id) {
                        tracing::info!("Serving shared download item ({} bytes)", file.size);
                        let _ = content_tx.send(FileContent::Path(path.clone()));
                    }
                }
            }
        }
    });

    Ok(RunningShareServer {
        handle,
        port: bound_port,
        protocol,
        urls,
        stop_tx: Some(stop_tx),
        event_task: Some(event_task),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_ipv4_and_ipv6_hosts_for_urls() {
        assert_eq!(format_url_host("192.168.0.41"), "192.168.0.41");
        assert_eq!(format_url_host("::1"), "[::1]");
        assert_eq!(format_url_host("[::1]"), "[::1]");
    }

    #[test]
    fn format_v2_client_error_explains_receiver_rejections_clearly() {
        let e401 = ClientError::StatusCode(localsend::http::StatusCodeError {
            status: 401,
            message: Some("invalid pin".into()),
        });
        let msg401 = format_v2_client_error("prepare-upload", "192.168.0.10", 53317, None, &e401)
            .to_string();
        assert!(msg401.contains("PIN required or incorrect"));
        assert!(msg401.contains("HTTP 401"));

        let e403 = ClientError::StatusCode(localsend::http::StatusCodeError {
            status: 403,
            message: Some("declined".into()),
        });
        let msg403 = format_v2_client_error("prepare-upload", "192.168.0.10", 53317, None, &e403)
            .to_string();
        assert!(msg403.contains("declined or rejected"));
        assert!(msg403.contains("HTTP 403"));

        let e409 = ClientError::StatusCode(localsend::http::StatusCodeError {
            status: 409,
            message: None,
        });
        let msg409 = format_v2_client_error("prepare-upload", "192.168.0.10", 53317, None, &e409)
            .to_string();
        assert!(msg409.contains("busy with another transfer session"));
        assert!(msg409.contains("HTTP 409"));
    }

    #[test]
    fn probe_deduplicator_enforces_inflight_cooldown_and_capacity_cap() {
        let mut d = ProbeDeduplicator::new(Duration::from_secs(2), 3);
        let t0 = Instant::now();

        // First probe accepted; duplicate while in-flight rejected.
        assert!(d.try_begin_at("192.168.0.10".into(), 53317, t0));
        assert!(!d.try_begin_at("192.168.0.10".into(), 53317, t0));

        // After completion, duplicate within cooldown rejected; allowed after cooldown.
        d.finish_at("192.168.0.10", 53317, t0 + Duration::from_millis(50));
        assert!(!d.try_begin_at(
            "192.168.0.10".into(),
            53317,
            t0 + Duration::from_millis(500)
        ));
        assert!(d.try_begin_at(
            "192.168.0.10".into(),
            53317,
            t0 + Duration::from_millis(2100)
        ));
        d.finish_at("192.168.0.10", 53317, t0 + Duration::from_millis(2100));

        // Capacity cap bounds table growth under spoofed floods.
        let t1 = t0 + Duration::from_millis(2100);
        assert!(d.try_begin_at("192.168.0.11".into(), 53317, t1));
        assert!(d.try_begin_at("192.168.0.12".into(), 53317, t1));
        assert!(!d.try_begin_at("192.168.0.13".into(), 53317, t1));
    }
}
