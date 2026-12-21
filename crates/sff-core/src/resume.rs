use crate::device_cert::DeviceIdentity;
use crate::integrity::{
    ConflictPolicy, DestinationDecision, finalize_part, hash_file_blake3, hash_file_sha256,
    part_path_for, resolve_destination_with_reserved, write_atomic_bytes_async,
    write_atomic_bytes_sync,
};
use crate::peers::now_unix;
use crate::sidecar_tls::{
    PinRateLimiter, SidecarAuthConfig, SidecarLimits, accept_sidecar_tls_with_timeout,
    authorize_sidecar_peer_with_rate_limit, bind_sidecar_tcp, build_sidecar_tls_acceptor,
    connect_sidecar_tls, describe_sidecar_rejection, extract_verified_client_fingerprint,
};
use crate::stats::TransferStats;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs;
use std::io::SeekFrom;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncSeekExt, AsyncWriteExt, BufReader};
use tokio::sync::{Mutex, Semaphore, oneshot};
use tokio_util::sync::CancellationToken;

pub const DEFAULT_RESUME_PORT: u16 = 53318;
const CHUNK_SIZE: usize = 512 * 1024;
const CHECKPOINT_INTERVAL_BYTES: u64 = 1024 * 1024;
const MAX_RESUME_HEADER_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResumeEntry {
    pub transfer_id: String,
    pub peer_fingerprint: Option<String>,
    pub file_name: String,
    pub total_bytes: u64,
    pub sha256_expected: Option<String>,
    pub part_path: PathBuf,
    pub final_path: PathBuf,
    pub bytes_received: u64,
    pub updated_unix: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct ResumeStore {
    #[serde(skip)]
    path: Option<PathBuf>,
    pub entries: Vec<ResumeEntry>,
}

impl ResumeStore {
    pub fn load(data_dir: &Path) -> Result<Self> {
        let path = data_dir.join("resume.json");
        if !path.exists() {
            return Ok(Self {
                path: Some(path),
                entries: Vec::new(),
            });
        }
        let content = fs::read_to_string(&path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        let mut store: Self = serde_json::from_str(&content)
            .with_context(|| format!("failed to parse {}", path.display()))?;
        store.path = Some(path);
        Ok(store)
    }

    pub fn save(&self) -> Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let json = serde_json::to_vec_pretty(self)?;
        write_atomic_bytes_sync(path, &json)
            .with_context(|| format!("failed to save {}", path.display()))?;
        Ok(())
    }

    pub fn snapshot_for_save(&self) -> Result<Option<(PathBuf, Vec<u8>)>> {
        let Some(path) = &self.path else {
            return Ok(None);
        };
        let json = serde_json::to_vec_pretty(self)?;
        Ok(Some((path.clone(), json)))
    }

    pub async fn persist_snapshot(snapshot: Option<(PathBuf, Vec<u8>)>) -> Result<()> {
        if let Some((path, data)) = snapshot {
            write_atomic_bytes_async(path.clone(), data)
                .await
                .with_context(|| format!("failed to save {}", path.display()))?;
        }
        Ok(())
    }

    /// Find an interrupted entry matching peer, file name, size, and SHA-256 whose
    /// `.sff.part` file still exists on disk. Returns the actual on-disk byte offset.
    pub fn find_resumable(
        &self,
        peer_fingerprint: Option<&str>,
        file_name: &str,
        total_bytes: u64,
        sha256_expected: Option<&str>,
    ) -> Option<(ResumeEntry, u64)> {
        self.entries.iter().find_map(|entry| {
            let fp_ok = match (entry.peer_fingerprint.as_deref(), peer_fingerprint) {
                (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                (None, None) => true,
                _ => false,
            };
            let sha_ok = match (entry.sha256_expected.as_deref(), sha256_expected) {
                (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                (None, None) => true,
                _ => false,
            };
            if fp_ok
                && sha_ok
                && entry.file_name == file_name
                && entry.total_bytes == total_bytes
                && entry.part_path.exists()
            {
                let disk_len = fs::metadata(&entry.part_path).ok()?.len().min(total_bytes);
                Some((entry.clone(), disk_len))
            } else {
                None
            }
        })
    }

    pub fn upsert(&mut self, entry: ResumeEntry) {
        if let Some(existing) = self.entries.iter_mut().find(|e| {
            e.part_path == entry.part_path
                && match (&e.peer_fingerprint, &entry.peer_fingerprint) {
                    (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                    (None, None) => true,
                    _ => false,
                }
        }) {
            *existing = entry;
        } else {
            self.entries.push(entry);
        }
        self.entries
            .sort_by_key(|b| std::cmp::Reverse(b.updated_unix));
    }

    pub fn remove_by_part(&mut self, part_path: &Path) {
        self.entries.retain(|e| e.part_path != part_path);
    }

    /// Remove stale entries whose `.sff.part` file is missing, or delete all partial files.
    pub fn clean(&mut self, delete_files: bool) -> usize {
        let mut removed = 0usize;
        self.entries.retain(|e| {
            if delete_files {
                let _ = fs::remove_file(&e.part_path);
                removed += 1;
                false
            } else if !e.part_path.exists() {
                removed += 1;
                false
            } else {
                true
            }
        });
        removed
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResumeRequest {
    pub transfer_id: String,
    #[serde(default)]
    pub peer_fingerprint: Option<String>,
    pub file_name: String,
    pub total_bytes: u64,
    pub sha256_expected: Option<String>,
    #[serde(default)]
    pub pin: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResumeAck {
    pub status: String, // "fresh" | "resume" | "skip_identical" | error code
    pub offset: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResumeFinalAck {
    pub ok: bool,
    pub status: String, // "committed" | "sha256_mismatch" | "finalize_failed"
    #[serde(default)]
    pub blake3_hex: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ResumeSendResult {
    pub resumed_from: u64,
    pub bytes_sent_this_attempt: u64,
    pub total_bytes: u64,
    pub skipped_identical: bool,
    /// Upload-only average throughput in bytes/sec (streaming phase only).
    pub average_bps: f64,
    /// End-to-end throughput in bytes/sec (pre-hash, handshake, upload, and final verification ack).
    pub end_to_end_bps: f64,
}

#[derive(Debug, Clone)]
pub struct ResumeReceivedFile {
    pub file_name: String,
    pub path: PathBuf,
    pub bytes: u64,
    pub resumed_from: u64,
    pub blake3_hex: String,
}

pub struct RunningResumeServer {
    pub port: u16,
    pub local_addr: SocketAddr,
    cancel: CancellationToken,
    stop_tx: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl RunningResumeServer {
    pub async fn stop(mut self) {
        self.cancel.cancel();
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

/// Start a dual-stack mTLS SFF offset-based resumable receive listener on TCP `port` (0 = ephemeral).
/// Uses [`SidecarLimits::default`].
pub async fn start_resume_server(
    port: u16,
    save_dir: PathBuf,
    conflict_policy: ConflictPolicy,
    auth: SidecarAuthConfig,
    resume_store: Arc<Mutex<ResumeStore>>,
    on_received: tokio::sync::mpsc::Sender<ResumeReceivedFile>,
) -> Result<RunningResumeServer> {
    start_resume_server_with_limits(
        port,
        save_dir,
        conflict_policy,
        auth,
        SidecarLimits::default(),
        resume_store,
        on_received,
    )
    .await
}

/// Like [`start_resume_server`] with explicit [`SidecarLimits`] (PIN rate limit, timeouts,
/// max concurrent connections, and file size cap).
pub async fn start_resume_server_with_limits(
    port: u16,
    save_dir: PathBuf,
    conflict_policy: ConflictPolicy,
    auth: SidecarAuthConfig,
    limits: SidecarLimits,
    resume_store: Arc<Mutex<ResumeStore>>,
    on_received: tokio::sync::mpsc::Sender<ResumeReceivedFile>,
) -> Result<RunningResumeServer> {
    start_resume_server_on(
        None,
        port,
        save_dir,
        conflict_policy,
        auth,
        limits,
        resume_store,
        on_received,
    )
    .await
}

/// Like [`start_resume_server_with_limits`] with an optional explicit `bind_addr` (e.g.
/// `Some(IpAddr::V4(Ipv4Addr::LOCALHOST))` for isolated loopback-only runtime testing).
#[allow(clippy::too_many_arguments)]
pub async fn start_resume_server_on(
    bind_addr: Option<IpAddr>,
    port: u16,
    save_dir: PathBuf,
    conflict_policy: ConflictPolicy,
    auth: SidecarAuthConfig,
    limits: SidecarLimits,
    resume_store: Arc<Mutex<ResumeStore>>,
    on_received: tokio::sync::mpsc::Sender<ResumeReceivedFile>,
) -> Result<RunningResumeServer> {
    tokio::fs::create_dir_all(&save_dir).await?;
    let listener = bind_sidecar_tcp(bind_addr, port).await?;
    let local_addr = listener.local_addr()?;
    let bound_port = local_addr.port();
    let acceptor = build_sidecar_tls_acceptor(&auth.identity)?;
    let (stop_tx, mut stop_rx) = oneshot::channel();
    let cancel = CancellationToken::new();
    let conn_limit = Arc::new(Semaphore::new(limits.max_concurrent_connections.max(1)));
    let pin_limiter = Arc::new(PinRateLimiter::new(
        limits.max_pin_failures,
        limits.pin_lockout_window,
    ));
    let active_paths: Arc<Mutex<HashSet<PathBuf>>> = Arc::new(Mutex::new(HashSet::new()));
    let limits = Arc::new(limits);

    let cancel_loop = cancel.clone();
    let task = tokio::spawn(async move {
        let mut child_tasks = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                _ = cancel_loop.cancelled() => break,
                _ = child_tasks.join_next(), if !child_tasks.is_empty() => {}
                accepted = listener.accept() => {
                    let Ok((stream, peer_addr)) = accepted else {
                        continue;
                    };
                    let Ok(permit) = conn_limit.clone().try_acquire_owned() else {
                        tracing::warn!("Resume connection limit reached; rejecting {}", peer_addr.ip());
                        drop(stream);
                        continue;
                    };
                    let _ = stream.set_nodelay(true);
                    let acceptor = acceptor.clone();
                    let save_dir = save_dir.clone();
                    let auth = auth.clone();
                    let limits = limits.clone();
                    let pin_limiter = pin_limiter.clone();
                    let active_paths = active_paths.clone();
                    let store = resume_store.clone();
                    let tx = on_received.clone();
                    let peer_ip = peer_addr.ip();
                    child_tasks.spawn(async move {
                        let _permit = permit;
                        let tls_stream = match accept_sidecar_tls_with_timeout(
                            &acceptor,
                            stream,
                            limits.handshake_timeout,
                        )
                        .await
                        {
                            Ok(s) => s,
                            Err(err) => {
                                tracing::warn!("Resume mTLS handshake rejected: {err:#}");
                                return;
                            }
                        };
                        if let Err(err) = handle_resume_conn(
                            tls_stream,
                            peer_ip,
                            &save_dir,
                            conflict_policy,
                            &auth,
                            &limits,
                            &pin_limiter,
                            active_paths,
                            store,
                            tx,
                        )
                        .await
                        {
                            tracing::warn!("Resumable transfer interrupted: {err:#}");
                        }
                    });
                }
            }
        }
        child_tasks.abort_all();
        while child_tasks.join_next().await.is_some() {}
    });

    Ok(RunningResumeServer {
        port: bound_port,
        local_addr,
        cancel,
        stop_tx: Some(stop_tx),
        task: Some(task),
    })
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

async fn write_resume_ack<W: tokio::io::AsyncWrite + Unpin>(
    w: &mut W,
    status: &str,
    offset: u64,
) -> Result<()> {
    let ack = serde_json::to_string(&ResumeAck {
        status: status.to_string(),
        offset,
    })?;
    w.write_all(format!("{ack}\n").as_bytes()).await?;
    w.flush().await?;
    Ok(())
}

async fn write_resume_final_ack<W: tokio::io::AsyncWrite + Unpin>(
    w: &mut W,
    ok: bool,
    status: &str,
    blake3_hex: Option<String>,
) -> Result<()> {
    let ack = serde_json::to_string(&ResumeFinalAck {
        ok,
        status: status.to_string(),
        blake3_hex,
    })?;
    w.write_all(format!("{ack}\n").as_bytes()).await?;
    w.flush().await?;
    Ok(())
}

async fn release_active_paths(
    active_paths: &Arc<Mutex<HashSet<PathBuf>>>,
    part_path: &Path,
    final_path: &Path,
) {
    let mut guard = active_paths.lock().await;
    guard.remove(part_path);
    guard.remove(final_path);
}

#[allow(clippy::too_many_arguments)]
async fn handle_resume_conn(
    stream: localsend::tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    peer_ip: IpAddr,
    save_dir: &Path,
    conflict_policy: ConflictPolicy,
    auth: &SidecarAuthConfig,
    limits: &SidecarLimits,
    pin_limiter: &PinRateLimiter,
    active_paths: Arc<Mutex<HashSet<PathBuf>>>,
    resume_store: Arc<Mutex<ResumeStore>>,
    on_received: tokio::sync::mpsc::Sender<ResumeReceivedFile>,
) -> Result<()> {
    // Always derive peer identity from the mTLS-verified client certificate, never from client JSON.
    let verified_fp = extract_verified_client_fingerprint(&stream)?;
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = BufReader::with_capacity(64 * 1024, read_half);
    let mut raw_header = Vec::new();
    let n = tokio::time::timeout(
        limits.header_read_timeout,
        (&mut reader)
            .take((MAX_RESUME_HEADER_BYTES + 1) as u64)
            .read_until(b'\n', &mut raw_header),
    )
    .await
    .context("resume handshake timed out")??;
    if n == 0 {
        anyhow::bail!("empty resume handshake");
    }
    if raw_header.len() > MAX_RESUME_HEADER_BYTES {
        anyhow::bail!("resume handshake exceeds {MAX_RESUME_HEADER_BYTES} byte limit");
    }
    let header_line =
        String::from_utf8(raw_header).context("resume handshake is not valid UTF-8")?;
    let req: ResumeRequest =
        serde_json::from_str(header_line.trim()).context("invalid resume handshake JSON")?;

    let dest_root = match authorize_sidecar_peer_with_rate_limit(
        auth,
        pin_limiter,
        peer_ip,
        &verified_fp,
        req.pin.as_deref(),
        save_dir,
    )
    .await
    {
        Ok(dir) => dir,
        Err(code) => {
            write_resume_ack(&mut write_half, code, 0).await?;
            anyhow::bail!("resume transfer rejected: {code}");
        }
    };

    if req.total_bytes > limits.max_file_bytes {
        write_resume_ack(&mut write_half, "file_too_large", 0).await?;
        anyhow::bail!(
            "resume transfer size {} exceeds limit {}",
            req.total_bytes,
            limits.max_file_bytes
        );
    }

    let Some(expected_sha256) = req
        .sha256_expected
        .as_deref()
        .filter(|s| is_valid_sha256_hex(s))
        .map(|s| s.to_ascii_lowercase())
    else {
        write_resume_ack(&mut write_half, "missing_sha256", 0).await?;
        anyhow::bail!("resume request missing valid 64-hex sha256_expected");
    };

    tokio::fs::create_dir_all(&dest_root).await?;

    let safe_name = localsend::util::filename::sanitize(
        &req.file_name,
        localsend::util::filename::Rules::Windows,
    );

    // Check if an interrupted partial transfer already exists on disk for this verified peer.
    let existing = {
        let guard = resume_store.lock().await;
        guard.find_resumable(
            Some(&verified_fp),
            &safe_name,
            req.total_bytes,
            Some(&expected_sha256),
        )
    };

    // Atomically lock `part_path` and `final_path` before opening/truncating any file.
    let mut opened_resume: Option<(PathBuf, PathBuf, u64, tokio::fs::File)> = None;
    if let Some((entry, disk_len)) = existing {
        {
            let mut active = active_paths.lock().await;
            if active.contains(&entry.part_path) || active.contains(&entry.final_path) {
                write_resume_ack(&mut write_half, "transfer_in_progress", 0).await?;
                anyhow::bail!("concurrent resume rejected: destination already in use");
            }
            active.insert(entry.part_path.clone());
            active.insert(entry.final_path.clone());
        }
        // Open existing `.sff.part` WITHOUT `create(true)` so a vanished file cannot silently
        // create a sparse zero-filled prefix; fall back cleanly to `"fresh"` if missing.
        match tokio::fs::OpenOptions::new()
            .write(true)
            .read(true)
            .open(&entry.part_path)
            .await
        {
            Ok(mut file) => {
                let actual_len = file
                    .metadata()
                    .await
                    .map(|m| m.len())
                    .unwrap_or(0)
                    .min(disk_len)
                    .min(req.total_bytes);
                file.set_len(actual_len).await?;
                file.seek(SeekFrom::Start(actual_len)).await?;
                opened_resume = Some((entry.part_path, entry.final_path, actual_len, file));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                release_active_paths(&active_paths, &entry.part_path, &entry.final_path).await;
            }
            Err(err) => {
                release_active_paths(&active_paths, &entry.part_path, &entry.final_path).await;
                return Err(err)
                    .with_context(|| format!("failed to open {}", entry.part_path.display()));
            }
        }
    }

    let (part_path, final_path, start_offset, status, mut file) =
        if let Some((part, dest, offset, file)) = opened_resume {
            (part, dest, offset, "resume", file)
        } else {
            let candidate = dest_root.join(&safe_name);
            let reserved_snapshot = active_paths.lock().await.clone();
            match resolve_destination_with_reserved(
                &candidate,
                Some(&expected_sha256),
                Some(req.total_bytes),
                conflict_policy,
                &reserved_snapshot,
            )
            .await
            {
                Ok(DestinationDecision::SkipIdentical { .. }) => {
                    write_resume_ack(&mut write_half, "skip_identical", req.total_bytes).await?;
                    return Ok(());
                }
                Ok(DestinationDecision::WriteTo(dest)) => {
                    let part = part_path_for(&dest);
                    {
                        let mut active = active_paths.lock().await;
                        if active.contains(&part) || active.contains(&dest) {
                            write_resume_ack(&mut write_half, "transfer_in_progress", 0).await?;
                            anyhow::bail!("destination path currently in use");
                        }
                        active.insert(part.clone());
                        active.insert(dest.clone());
                    }
                    let open_res = tokio::fs::OpenOptions::new()
                        .create(true)
                        .truncate(true)
                        .write(true)
                        .read(true)
                        .open(&part)
                        .await;
                    let file = match open_res {
                        Ok(f) => f,
                        Err(err) => {
                            release_active_paths(&active_paths, &part, &dest).await;
                            return Err(err)
                                .with_context(|| format!("failed to open {}", part.display()));
                        }
                    };
                    (part, dest, 0u64, "fresh", file)
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    write_resume_ack(&mut write_half, "transfer_in_progress", 0).await?;
                    anyhow::bail!("destination path currently in use: {err}");
                }
                Err(err) => return Err(err.into()),
            }
        };

    // Execute transfer body and ensure `active_paths` is always released on exit.
    let transfer_result: Result<()> = async {
        write_resume_ack(&mut write_half, status, start_offset).await?;

        // Record initial entry keyed by (part_path, verified_fp) without blocking inside lock.
        let mut bytes_received = start_offset;
        let mut since_checkpoint = 0u64;
        {
            let snap = {
                let mut guard = resume_store.lock().await;
                guard.upsert(ResumeEntry {
                    transfer_id: req.transfer_id.clone(),
                    peer_fingerprint: Some(verified_fp.clone()),
                    file_name: safe_name.clone(),
                    total_bytes: req.total_bytes,
                    sha256_expected: Some(expected_sha256.clone()),
                    part_path: part_path.clone(),
                    final_path: final_path.clone(),
                    bytes_received,
                    updated_unix: now_unix(),
                });
                guard.snapshot_for_save().ok().flatten()
            };
            let _ = ResumeStore::persist_snapshot(snap).await;
        }

        let mut buf = vec![0u8; CHUNK_SIZE];
        let mut inline_hashers = if start_offset == 0 {
            Some((Sha256::new(), blake3::Hasher::new()))
        } else {
            None
        };
        let mut read_err: Option<anyhow::Error> = None;
        while bytes_received < req.total_bytes {
            let to_read = (req.total_bytes - bytes_received).min(buf.len() as u64) as usize;
            let read_res =
                tokio::time::timeout(limits.body_idle_timeout, reader.read(&mut buf[..to_read]))
                    .await;
            match read_res {
                Err(_) => {
                    read_err = Some(anyhow::anyhow!(
                        "resume read idle timeout at {bytes_received}/{} bytes",
                        req.total_bytes
                    ));
                    break;
                }
                Ok(Ok(0)) => {
                    read_err = Some(anyhow::anyhow!(
                        "connection closed at {bytes_received}/{} bytes",
                        req.total_bytes
                    ));
                    break;
                }
                Ok(Ok(read_n)) => {
                    if let Some((sha, b3)) = inline_hashers.as_mut() {
                        sha.update(&buf[..read_n]);
                        b3.update(&buf[..read_n]);
                    }
                    if let Err(err) = file.write_all(&buf[..read_n]).await {
                        read_err = Some(err.into());
                        break;
                    }
                    bytes_received += read_n as u64;
                    since_checkpoint += read_n as u64;
                    if since_checkpoint >= CHECKPOINT_INTERVAL_BYTES {
                        let _ = file.flush().await;
                        since_checkpoint = 0;
                        let snap = {
                            let mut guard = resume_store.lock().await;
                            guard.upsert(ResumeEntry {
                                transfer_id: req.transfer_id.clone(),
                                peer_fingerprint: Some(verified_fp.clone()),
                                file_name: safe_name.clone(),
                                total_bytes: req.total_bytes,
                                sha256_expected: Some(expected_sha256.clone()),
                                part_path: part_path.clone(),
                                final_path: final_path.clone(),
                                bytes_received,
                                updated_unix: now_unix(),
                            });
                            guard.snapshot_for_save().ok().flatten()
                        };
                        let _ = ResumeStore::persist_snapshot(snap).await;
                    }
                }
                Ok(Err(err)) => {
                    read_err = Some(err.into());
                    break;
                }
            }
        }

        file.flush().await?;
        drop(file);

        if let Some(err) = read_err {
            // Preserve `.sff.part` and save exact offset for resume after Wi-Fi recovery.
            let snap = {
                let mut guard = resume_store.lock().await;
                guard.upsert(ResumeEntry {
                    transfer_id: req.transfer_id,
                    peer_fingerprint: Some(verified_fp),
                    file_name: safe_name,
                    total_bytes: req.total_bytes,
                    sha256_expected: Some(expected_sha256),
                    part_path: part_path.clone(),
                    final_path: final_path.clone(),
                    bytes_received,
                    updated_unix: now_unix(),
                });
                guard.snapshot_for_save().ok().flatten()
            };
            let _ = ResumeStore::persist_snapshot(snap).await;
            return Err(err);
        }

        // Always verify mandatory SHA-256 before committing; fresh transfers verify inline
        // without re-reading the entire file from disk, while resumed transfers verify full `.sff.part`.
        let (actual, precomputed_blake3) = if let Some((sha, b3)) = inline_hashers {
            let digest = sha.finalize();
            let mut hex = String::with_capacity(64);
            for b in digest {
                use std::fmt::Write as _;
                let _ = write!(&mut hex, "{b:02x}");
            }
            (hex, Some(b3.finalize().to_hex().to_string()))
        } else {
            (hash_file_sha256(&part_path).await?, None)
        };
        if !actual.eq_ignore_ascii_case(&expected_sha256) {
            let _ = tokio::fs::remove_file(&part_path).await;
            let snap = {
                let mut guard = resume_store.lock().await;
                guard.remove_by_part(&part_path);
                guard.snapshot_for_save().ok().flatten()
            };
            let _ = ResumeStore::persist_snapshot(snap).await;
            let _ = write_resume_final_ack(&mut write_half, false, "sha256_mismatch", None).await;
            anyhow::bail!(
                "SHA-256 mismatch on completed resume file (expected {expected_sha256}, got {actual})"
            );
        }

        if let Err(err) = finalize_part(&part_path, &final_path).await {
            let _ = write_resume_final_ack(&mut write_half, false, "finalize_failed", None).await;
            return Err(err.into());
        }
        {
            let snap = {
                let mut guard = resume_store.lock().await;
                guard.remove_by_part(&part_path);
                guard.snapshot_for_save().ok().flatten()
            };
            let _ = ResumeStore::persist_snapshot(snap).await;
        }

        let blake3_hex = match precomputed_blake3 {
            Some(hex) => hex,
            None => hash_file_blake3(&final_path)
                .await
                .map(|d| d.blake3_hex)
                .unwrap_or_default(),
        };

        write_resume_final_ack(&mut write_half, true, "committed", Some(blake3_hex.clone()))
            .await?;

        let _ = on_received
            .send(ResumeReceivedFile {
                file_name: final_path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or(safe_name),
                path: final_path.clone(),
                bytes: req.total_bytes,
                resumed_from: start_offset,
                blake3_hex,
            })
            .await;

        Ok(())
    }
    .await;

    release_active_paths(&active_paths, &part_path, &final_path).await;
    transfer_result
}

/// Send a file via SFF's mTLS resumable protocol, automatically skipping ahead to the
/// server's saved offset when resuming after an interrupted transfer.
#[allow(clippy::too_many_arguments)]
pub async fn send_file_resumable(
    identity: &DeviceIdentity,
    addr: &str,
    expected_fingerprint: Option<&str>,
    pin: Option<&str>,
    path: &Path,
    interface: Option<String>,
    max_bytes_this_attempt: Option<u64>,
    on_progress: impl Fn(u64, u64, f64, f64, Option<f64>),
) -> Result<ResumeSendResult> {
    let overall_start = std::time::Instant::now();
    let meta = tokio::fs::metadata(path)
        .await
        .with_context(|| format!("failed to stat {}", path.display()))?;
    let total_bytes = meta.len();
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .context("file has no name")?;
    let sha256_expected = hash_file_sha256(path).await?;
    let transfer_id = format!("{}-{file_name}-{total_bytes}", &sha256_expected[..12]);

    let stream = connect_sidecar_tls(addr, identity, expected_fingerprint).await?;
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = BufReader::new(read_half);

    let req = serde_json::to_string(&ResumeRequest {
        transfer_id,
        peer_fingerprint: Some(identity.fingerprint.clone()),
        file_name,
        total_bytes,
        sha256_expected: Some(sha256_expected),
        pin: pin.map(str::to_string),
    })?;
    write_half.write_all(format!("{req}\n").as_bytes()).await?;
    write_half.flush().await?;

    let mut ack_line = String::new();
    let n = reader.read_line(&mut ack_line).await?;
    if n == 0 {
        anyhow::bail!("resume server closed before sending ack");
    }
    let ack: ResumeAck = serde_json::from_str(ack_line.trim()).context("invalid resume ack")?;
    match ack.status.as_str() {
        "skip_identical" => {
            return Ok(ResumeSendResult {
                resumed_from: total_bytes,
                bytes_sent_this_attempt: 0,
                total_bytes,
                skipped_identical: true,
                average_bps: 0.0,
                end_to_end_bps: 0.0,
            });
        }
        "fresh" | "resume" => {}
        other => {
            anyhow::bail!("resume {}", describe_sidecar_rejection(other));
        }
    }
    if ack.offset > total_bytes {
        anyhow::bail!(
            "resume server returned invalid offset {} > total_bytes {}",
            ack.offset,
            total_bytes
        );
    }

    let mut file = tokio::fs::File::open(path).await?;
    file.seek(SeekFrom::Start(ack.offset)).await?;

    let mut stats = TransferStats::new(total_bytes, interface);
    stats.record_initial(ack.offset);
    let mut sent_total = ack.offset;
    let mut sent_this = 0u64;
    let mut buf = vec![0u8; CHUNK_SIZE];

    while sent_total < total_bytes {
        let mut to_read = (total_bytes - sent_total).min(buf.len() as u64) as usize;
        if let Some(cap) = max_bytes_this_attempt {
            let remaining_cap = cap.saturating_sub(sent_this);
            if remaining_cap == 0 {
                break;
            }
            to_read = to_read.min(remaining_cap as usize);
        }
        let read_n = file.read(&mut buf[..to_read]).await?;
        if read_n == 0 {
            anyhow::bail!(
                "unexpected EOF reading source file at {sent_total}/{total_bytes} bytes"
            );
        }
        write_half.write_all(&buf[..read_n]).await?;
        sent_total += read_n as u64;
        sent_this += read_n as u64;
        stats.record(sent_total);
        let snap = stats.snapshot();
        on_progress(
            snap.bytes_done,
            snap.bytes_total,
            snap.instant_bps,
            snap.average_bps,
            snap.eta_seconds,
        );
    }

    write_half.flush().await?;
    let upload_snap = stats.snapshot();

    // Wait for server SHA-256 verification and atomic commit ack when full file was sent.
    if sent_total == total_bytes {
        let mut final_line = String::new();
        let fn_read = tokio::time::timeout(
            std::time::Duration::from_secs(60),
            reader.read_line(&mut final_line),
        )
        .await
        .context("timed out waiting for resume server verification ack")??;
        if fn_read == 0 {
            anyhow::bail!("resume server closed before sending final verification ack");
        }
        let final_ack: ResumeFinalAck =
            serde_json::from_str(final_line.trim()).context("invalid resume final ack")?;
        if !final_ack.ok {
            anyhow::bail!("resume {}", describe_sidecar_rejection(&final_ack.status));
        }
        on_progress(
            total_bytes,
            total_bytes,
            upload_snap.average_bps,
            upload_snap.average_bps,
            Some(0.0),
        );
    }

    let total_elapsed = overall_start.elapsed().as_secs_f64();
    let end_to_end_bps = if total_elapsed > 0.0 {
        sent_this as f64 / total_elapsed
    } else {
        upload_snap.average_bps
    };
    Ok(ResumeSendResult {
        resumed_from: ack.offset,
        bytes_sent_this_attempt: sent_this,
        total_bytes,
        skipped_identical: false,
        average_bps: upload_snap.average_bps,
        end_to_end_bps,
    })
}
