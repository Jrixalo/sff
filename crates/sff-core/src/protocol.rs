use crate::device_cert::DeviceIdentity;
use crate::integrity::{
    ConflictPolicy, DestinationDecision, finalize_part, hash_file_blake3, part_path_for,
    resolve_destination,
};
use crate::net_diag::is_virtual_interface_name;
use crate::peers::{PeerRecord, PeerStore, now_unix};
use crate::stats::TransferStats;
use anyhow::{Context, Result};
use localsend::crypto::hash::sha256_file_content;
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
use std::time::Duration;
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio_util::sync::CancellationToken;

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
pub fn local_share_urls(protocol: ProtocolType, port: u16, pin_interface: Option<&str>) -> Vec<String> {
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
            && v6.is_unicast_link_local()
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
    let cancel = CancellationToken::new();
    let sha256 = sha256_file_content(FileContent::Path(path.to_path_buf()), &cancel, |_| {})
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
        ProtocolType::Http => Ok(LsHttpClientV2::try_new_without_cert()?),
    }
}

fn is_https_fallback_eligible(err: &ClientError) -> bool {
    err.is_unreachable()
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
    let attempts: Vec<ProtocolType> = match (preferred_protocol, http_fallback) {
        (ProtocolType::Https, true) => vec![ProtocolType::Https, ProtocolType::Http],
        (p, _) => vec![p],
    };

    let mut last_err = None;
    for proto in attempts {
        let client = make_client(identity, proto, None, Some(timeout))?;
        let payload = identity.to_register_dto_v2(local_port, proto, false);
        match client.register(proto, ip, port, payload).await {
            Ok(res) => {
                let fp = res.cert_fingerprint.or_else(|| {
                    if res.body.fingerprint.is_empty() {
                        None
                    } else {
                        Some(res.body.fingerprint.to_uppercase())
                    }
                });
                return Ok(PeerRecord {
                    alias: res.body.alias,
                    fingerprint: fp,
                    ip: ip.to_string(),
                    port,
                    protocol: proto,
                    device_model: res.body.device_model,
                    pinned: false,
                    trusted: false,
                    auto_accept: false,
                    save_dir: None,
                    last_seen_unix: now_unix(),
                });
            }
            Err(err) => {
                let can_fallback = proto == ProtocolType::Https
                    && http_fallback
                    && is_https_fallback_eligible(&err);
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

/// Run UDP multicast (`224.0.0.167:53317` + IPv6 `ff12::fd3a:e420`) discovery for `duration`,
/// answering announcements via HTTP/HTTPS register and saving peers into `store`.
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

    let mc = start_multicast(
        MulticastConfig {
            group: DEFAULT_MULTICAST_GROUP,
            group_v6: Some(DEFAULT_MULTICAST_GROUP_V6),
            port,
            interface_filter,
            device: identity.to_multicast_device(port, protocol, false),
            event_tx,
        },
        stop_rx,
    )
    .await?;

    let announce_task = tokio::spawn({
        let mc_ref = Arc::new(mc);
        let mc_announce = mc_ref.clone();
        let h = tokio::spawn(async move {
            mc_announce.announce().await;
        });
        async move {
            let _ = h.await;
            mc_ref
        }
    });

    let mut discovered = Vec::new();
    let deadline = tokio::time::Instant::now() + duration;
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => break,
            evt = event_rx.recv() => match evt {
                Some(MulticastEvent::Discovered { ip, scope_id, message }) => {
                    if message.fingerprint.eq_ignore_ascii_case(&identity.fingerprint) {
                        continue;
                    }
                    let ip_str = match (ip, scope_id) {
                        (IpAddr::V6(v6), Some(scope)) if v6.is_unicast_link_local() => {
                            format!("{v6}%{scope}")
                        }
                        _ => ip.to_string(),
                    };
                    let rec = match probe_peer(
                        identity,
                        &ip_str,
                        message.port,
                        message.protocol,
                        http_fallback,
                        Duration::from_secs(3),
                        port,
                    )
                    .await
                    {
                        Ok(r) => r,
                        Err(_) => PeerRecord {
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
                    };
                    store.upsert(rec.clone());
                    discovered.push(rec);
                }
                Some(MulticastEvent::SocketsFailed) | None => break,
            }
        }
    }

    let _ = stop_tx.send(());
    let mc = announce_task.await?;
    mc.wait_stopped().await;
    Ok(discovered)
}

#[derive(Debug, Clone)]
pub struct SendOutcome {
    pub protocol_used: ProtocolType,
    pub peer_fingerprint: Option<String>,
    pub files_sent: usize,
    pub total_bytes: u64,
    pub average_bps: f64,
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

    let mut files_map = HashMap::new();
    let mut path_by_id = HashMap::new();
    let mut total_bytes = 0u64;
    for path in paths {
        let id = uuid::Uuid::new_v4().to_string();
        let dto = build_file_dto(id.clone(), path).await?;
        total_bytes += dto.size;
        path_by_id.insert(id.clone(), path.clone());
        files_map.insert(id, dto);
    }

    let attempts: Vec<ProtocolType> = match (opts.protocol, opts.http_fallback) {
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
        match client.register(proto, &opts.ip, opts.port, reg).await {
            Ok(res) => {
                chosen_proto = proto;
                public_key = res.public_key;
                if let Some(fp) = res.cert_fingerprint {
                    peer_fp = Some(fp);
                }
                last_err = None;
                break;
            }
            Err(err) => {
                let can_fallback = proto == ProtocolType::Https
                    && opts.http_fallback
                    && is_https_fallback_eligible(&err);
                last_err = Some(err);
                if !can_fallback {
                    break;
                }
            }
        }
    }

    if let Some(err) = last_err {
        return Err(anyhow::anyhow!(
            "could not connect to {}:{} — {err}",
            opts.ip,
            opts.port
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
            &opts.ip,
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
        .map_err(|e| anyhow::anyhow!("prepare-upload failed: {e}"))?;

    if prep.status_code == 204 || prep.response.is_none() {
        return Ok(SendOutcome {
            protocol_used: chosen_proto,
            peer_fingerprint: peer_fp,
            files_sent: 0,
            total_bytes: 0,
            average_bps: 0.0,
        });
    }

    let prep_resp = prep.response.unwrap();
    let stats = Arc::new(StdMutex::new(TransferStats::new(
        total_bytes,
        opts.interface.clone(),
    )));
    let on_progress = Arc::new(on_progress);
    let mut completed_bytes = 0u64;
    let mut files_sent = 0usize;

    let ls_client = LsHttpClient::V2(client);
    for (file_id, token) in prep_resp.files {
        let Some(path) = path_by_id.get(&file_id) else {
            continue;
        };
        let file_size = files_map.get(&file_id).map(|f| f.size).unwrap_or(0);
        let stats_cb = stats.clone();
        let prog_cb = on_progress.clone();
        let base_done = completed_bytes;
        ls_client
            .upload(
                chosen_proto,
                &opts.ip,
                opts.port,
                public_key.clone(),
                &prep_resp.session_id,
                &file_id,
                &token,
                FileContent::Path(path.clone()),
                move |sent| {
                    let overall = base_done + sent;
                    let mut st = stats_cb.lock().unwrap();
                    st.record(overall);
                    let snap = st.snapshot();
                    prog_cb(overall, snap.bytes_total, snap.instant_bps, snap.eta_seconds);
                },
                cancel.clone(),
            )
            .await
            .with_context(|| format!("upload failed for {}", path.display()))?;
        completed_bytes += file_size;
        files_sent += 1;
    }

    let final_snap = stats.lock().unwrap().snapshot();
    Ok(SendOutcome {
        protocol_used: chosen_proto,
        peer_fingerprint: peer_fp,
        files_sent,
        total_bytes: completed_bytes,
        average_bps: final_snap.average_bps,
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
    pub file_name: String,
    pub path: PathBuf,
    pub bytes: u64,
    pub blake3_hex: String,
}

pub struct RunningReceiveServer {
    pub handle: ServerHandle,
    pub multicast: Option<MulticastHandle>,
    pub port: u16,
    pub protocol: ProtocolType,
    stop_http_tx: Option<oneshot::Sender<()>>,
    stop_mc_tx: Option<oneshot::Sender<()>>,
    event_task: Option<tokio::task::JoinHandle<()>>,
}

impl RunningReceiveServer {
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
        self.handle.wait_stopped().await;
        drop(self.handle);
        if let Some(task) = self.event_task.take() {
            let _ = task.await;
        }
    }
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

    let (multicast, stop_mc_tx) = if opts.enable_multicast {
        let interface_filter = build_interface_filter(opts.pin_interface.as_deref())?;
        let (mc_tx, mut mc_rx) = mpsc::channel(64);
        let (stop_mc_tx, stop_mc_rx) = oneshot::channel();
        match start_multicast(
            MulticastConfig {
                group: DEFAULT_MULTICAST_GROUP,
                group_v6: Some(DEFAULT_MULTICAST_GROUP_V6),
                port: bound_port,
                interface_filter,
                device: identity.to_multicast_device(bound_port, opts.protocol, false),
                event_tx: mc_tx,
            },
            stop_mc_rx,
        )
        .await
        {
            Ok(mc) => {
                let mc_id = identity.clone();
                let mc_store = peer_store.clone();
                let mc_proto = opts.protocol;
                tokio::spawn(async move {
                    while let Some(evt) = mc_rx.recv().await {
                        if let MulticastEvent::Discovered {
                            ip,
                            scope_id,
                            message,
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
                            if let Ok(rec) = probe_peer(
                                &mc_id,
                                &ip_str,
                                message.port,
                                message.protocol,
                                true,
                                Duration::from_secs(3),
                                bound_port,
                            )
                            .await
                            {
                                tracing::info!("Discovered peer {} ({}:{})", rec.alias, rec.ip, rec.port);
                                if let Some(store) = &mc_store {
                                    let mut guard = store.lock().await;
                                    guard.upsert(rec);
                                    let _ = guard.save();
                                }
                            } else {
                                let _ = mc_proto;
                            }
                        }
                    }
                });
                (Some(mc), Some(stop_mc_tx))
            }
            Err(err) => {
                tracing::warn!("Multicast unavailable ({err:#}); HTTP/HTTPS server still active");
                (None, None)
            }
        }
    } else {
        (None, None)
    };

    let save_dir = opts.save_dir.clone();
    let auto_accept = opts.auto_accept;
    let conflict_policy = opts.conflict_policy;
    let iface_label = opts.pin_interface.clone();

    let event_task = tokio::spawn(async move {
        let mut planned_dests: HashMap<(String, String), PathBuf> = HashMap::new();
        while let Some(evt) = event_rx.recv().await {
            match evt {
                ServerEventV2::Register { ip, info } => {
                    tracing::info!("Register from {} ({ip}:{})", info.alias, info.port);
                    if let Some(store) = &peer_store {
                        let mut guard = store.lock().await;
                        guard.upsert(PeerRecord {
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
                        });
                        let _ = guard.save();
                    }
                }
                ServerEventV2::PrepareUpload {
                    session_id,
                    ip,
                    info,
                    sender_fingerprint,
                    files,
                    decision_tx,
                    ..
                } => {
                    let (allowed, dest_dir) = if let Some(store) = &peer_store {
                        let guard = store.lock().await;
                        let allowed = guard
                            .should_auto_accept(sender_fingerprint.as_deref(), auto_accept);
                        let dir = guard.save_dir_for(sender_fingerprint.as_deref(), &save_dir);
                        (allowed, dir)
                    } else {
                        (auto_accept, save_dir.clone())
                    };

                    if !allowed {
                        tracing::info!(
                            "Declining session {session_id} from {} ({ip}) — not trusted/auto-accept (pass --yes or trust peer)",
                            info.alias
                        );
                        let _ = decision_tx.send(PrepareUploadDecisionV2::Decline);
                        continue;
                    }

                    let _ = tokio::fs::create_dir_all(&dest_dir).await;
                    let mut accepted_ids = HashSet::new();
                    let mut skipped = 0usize;
                    for (file_id, file) in &files {
                        let safe_name = sanitize(&file.file_name, Rules::Windows);
                        let candidate = dest_dir.join(&safe_name);
                        match resolve_destination(
                            &candidate,
                            file.sha256.as_deref(),
                            Some(file.size),
                            conflict_policy,
                        )
                        .await
                        {
                            Ok(DestinationDecision::SkipIdentical { existing, .. }) => {
                                skipped += 1;
                                tracing::info!("Skipping identical file: {}", existing.display());
                            }
                            Ok(DestinationDecision::WriteTo(final_dest)) => {
                                planned_dests.insert((session_id.clone(), file_id.clone()), final_dest);
                                accepted_ids.insert(file_id.clone());
                            }
                            Err(err) => {
                                tracing::warn!("Failed to resolve destination path (error kind: {:?})", err.kind());
                            }
                        }
                    }

                    tracing::info!(
                        "Accepting session {session_id} from {} ({ip}) -> {} (accept={}, skip_identical={skipped})",
                        info.alias,
                        dest_dir.display(),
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
                    let final_dest = planned_dests
                        .remove(&(session_id.clone(), file_id))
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
                                tracing::info!(
                                    "Saved {} ({}, blake3={})",
                                    final_dest.display(),
                                    snap.summary_line(),
                                    &blake3_hex[..blake3_hex.len().min(12)]
                                );
                                if let Some(tx) = tx_out {
                                    let _ = tx
                                        .send(ReceivedFile {
                                            session_id,
                                            file_name,
                                            path: final_dest,
                                            bytes: expected_size,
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
                ServerEventV2::SessionEnd { session_id, reason } => {
                    if reason != SessionEndReasonV2::Finished {
                        tracing::warn!("Session {session_id} ended: {reason:?}");
                    }
                }
                ServerEventV2::ListenerFailed { error } => {
                    tracing::error!("Listener failed: {error}");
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
        event_task: Some(event_task),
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
    let urls = local_share_urls(protocol, bound_port, pin_interface);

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
                        tracing::info!("Serving {} ({} bytes)", file.file_name, file.size);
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
}
