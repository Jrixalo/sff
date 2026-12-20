use crate::device_cert::DeviceIdentity;
use crate::integrity::{
    ConflictPolicy, DestinationDecision, finalize_part, hash_file_blake3, hash_file_sha256,
    part_path_for, resolve_destination,
};
use crate::peers::now_unix;
use crate::sidecar_tls::{
    SidecarAuthConfig, authorize_sidecar_peer, bind_dual_stack_tcp, build_sidecar_tls_acceptor,
    connect_sidecar_tls, extract_verified_client_fingerprint,
};
use crate::stats::TransferStats;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::SeekFrom;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncSeekExt, AsyncWriteExt, BufReader};
use tokio::sync::{Mutex, oneshot};

pub const DEFAULT_RESUME_PORT: u16 = 53318;
const CHUNK_SIZE: usize = 256 * 1024;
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
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(self)?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, json)?;
        fs::rename(&tmp, path)?;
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
        if let Some(existing) = self
            .entries
            .iter_mut()
            .find(|e| e.transfer_id == entry.transfer_id || e.part_path == entry.part_path)
        {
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
    pub status: String, // "fresh" | "resume" | "skip_identical"
    pub offset: u64,
}

#[derive(Debug, Clone)]
pub struct ResumeSendResult {
    pub resumed_from: u64,
    pub bytes_sent_this_attempt: u64,
    pub total_bytes: u64,
    pub skipped_identical: bool,
    pub average_bps: f64,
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
    stop_tx: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl RunningResumeServer {
    pub async fn stop(mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

/// Start a dual-stack mTLS SFF offset-based resumable receive listener on TCP `port` (0 = ephemeral).
/// Derives peer identity solely from the verified mTLS client certificate, enforces PIN/trust
/// authorization, keeps `.sff.part`, and records exact `bytes_received` on socket drop.
pub async fn start_resume_server(
    port: u16,
    save_dir: PathBuf,
    conflict_policy: ConflictPolicy,
    auth: SidecarAuthConfig,
    resume_store: Arc<Mutex<ResumeStore>>,
    on_received: tokio::sync::mpsc::Sender<ResumeReceivedFile>,
) -> Result<RunningResumeServer> {
    tokio::fs::create_dir_all(&save_dir).await?;
    let listener = bind_dual_stack_tcp(port).await?;
    let bound_port = listener.local_addr()?.port();
    let acceptor = build_sidecar_tls_acceptor(&auth.identity)?;
    let (stop_tx, mut stop_rx) = oneshot::channel();

    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _addr)) = accepted else {
                        continue;
                    };
                    let _ = stream.set_nodelay(true);
                    let acceptor = acceptor.clone();
                    let save_dir = save_dir.clone();
                    let auth = auth.clone();
                    let store = resume_store.clone();
                    let tx = on_received.clone();
                    tokio::spawn(async move {
                        let tls_stream = match acceptor.accept(stream).await {
                            Ok(s) => s,
                            Err(err) => {
                                tracing::warn!("Resume mTLS handshake rejected: {err:#}");
                                return;
                            }
                        };
                        if let Err(err) = handle_resume_conn(
                            tls_stream,
                            &save_dir,
                            conflict_policy,
                            &auth,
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
    });

    Ok(RunningResumeServer {
        port: bound_port,
        stop_tx: Some(stop_tx),
        task: Some(task),
    })
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

async fn handle_resume_conn(
    stream: localsend::tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    save_dir: &Path,
    conflict_policy: ConflictPolicy,
    auth: &SidecarAuthConfig,
    resume_store: Arc<Mutex<ResumeStore>>,
    on_received: tokio::sync::mpsc::Sender<ResumeReceivedFile>,
) -> Result<()> {
    // Always derive peer identity from the mTLS-verified client certificate, never from client JSON.
    let verified_fp = extract_verified_client_fingerprint(&stream)?;
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = BufReader::new(read_half);
    let mut raw_header = Vec::new();
    let n = (&mut reader)
        .take((MAX_RESUME_HEADER_BYTES + 1) as u64)
        .read_until(b'\n', &mut raw_header)
        .await?;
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

    let dest_root =
        match authorize_sidecar_peer(auth, &verified_fp, req.pin.as_deref(), save_dir).await {
            Ok(dir) => dir,
            Err(code) => {
                let ack = serde_json::to_string(&ResumeAck {
                    status: code.to_string(),
                    offset: 0,
                })?;
                write_half.write_all(format!("{ack}\n").as_bytes()).await?;
                write_half.flush().await?;
                anyhow::bail!("resume transfer rejected: {code}");
            }
        };

    let Some(expected_sha256) = req
        .sha256_expected
        .as_deref()
        .filter(|s| is_valid_sha256_hex(s))
        .map(|s| s.to_ascii_lowercase())
    else {
        let ack = serde_json::to_string(&ResumeAck {
            status: "missing_sha256".to_string(),
            offset: 0,
        })?;
        write_half.write_all(format!("{ack}\n").as_bytes()).await?;
        write_half.flush().await?;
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

    let (part_path, final_path, start_offset, status) = if let Some((entry, disk_len)) = existing {
        (entry.part_path, entry.final_path, disk_len, "resume")
    } else {
        let candidate = dest_root.join(&safe_name);
        match resolve_destination(
            &candidate,
            Some(&expected_sha256),
            Some(req.total_bytes),
            conflict_policy,
        )
        .await?
        {
            DestinationDecision::SkipIdentical { .. } => {
                let ack = serde_json::to_string(&ResumeAck {
                    status: "skip_identical".to_string(),
                    offset: req.total_bytes,
                })?;
                write_half.write_all(format!("{ack}\n").as_bytes()).await?;
                write_half.flush().await?;
                return Ok(());
            }
            DestinationDecision::WriteTo(dest) => {
                let part = part_path_for(&dest);
                (part, dest, 0u64, "fresh")
            }
        }
    };

    let ack = serde_json::to_string(&ResumeAck {
        status: status.to_string(),
        offset: start_offset,
    })?;
    write_half.write_all(format!("{ack}\n").as_bytes()).await?;
    write_half.flush().await?;

    let mut file = tokio::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .read(true)
        .open(&part_path)
        .await
        .with_context(|| format!("failed to open {}", part_path.display()))?;
    file.set_len(start_offset).await?;
    file.seek(SeekFrom::Start(start_offset)).await?;

    // Record initial entry keyed by mTLS-verified fingerprint.
    let mut bytes_received = start_offset;
    let mut since_checkpoint = 0u64;
    {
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
        let _ = guard.save();
    }

    let mut buf = vec![0u8; CHUNK_SIZE];
    let mut read_err: Option<anyhow::Error> = None;
    while bytes_received < req.total_bytes {
        let to_read = (req.total_bytes - bytes_received).min(buf.len() as u64) as usize;
        match reader.read(&mut buf[..to_read]).await {
            Ok(0) => {
                read_err = Some(anyhow::anyhow!(
                    "connection closed at {bytes_received}/{} bytes",
                    req.total_bytes
                ));
                break;
            }
            Ok(read_n) => {
                if let Err(err) = file.write_all(&buf[..read_n]).await {
                    read_err = Some(err.into());
                    break;
                }
                bytes_received += read_n as u64;
                since_checkpoint += read_n as u64;
                if since_checkpoint >= CHECKPOINT_INTERVAL_BYTES {
                    let _ = file.flush().await;
                    since_checkpoint = 0;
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
                    let _ = guard.save();
                }
            }
            Err(err) => {
                read_err = Some(err.into());
                break;
            }
        }
    }

    file.flush().await?;
    drop(file);

    if let Some(err) = read_err {
        // Preserve `.sff.part` and save exact offset for resume after Wi-Fi recovery!
        let mut guard = resume_store.lock().await;
        guard.upsert(ResumeEntry {
            transfer_id: req.transfer_id,
            peer_fingerprint: Some(verified_fp),
            file_name: safe_name,
            total_bytes: req.total_bytes,
            sha256_expected: Some(expected_sha256),
            part_path,
            final_path,
            bytes_received,
            updated_unix: now_unix(),
        });
        let _ = guard.save();
        return Err(err);
    }

    // Always verify mandatory SHA-256 before committing; mismatch discards corrupt `.sff.part`.
    let actual = hash_file_sha256(&part_path).await?;
    if !actual.eq_ignore_ascii_case(&expected_sha256) {
        let _ = tokio::fs::remove_file(&part_path).await;
        let mut guard = resume_store.lock().await;
        guard.remove_by_part(&part_path);
        let _ = guard.save();
        anyhow::bail!(
            "SHA-256 mismatch on completed resume file (expected {expected_sha256}, got {actual})"
        );
    }

    finalize_part(&part_path, &final_path).await?;
    {
        let mut guard = resume_store.lock().await;
        guard.remove_by_part(&part_path);
        let _ = guard.save();
    }

    let blake3_hex = hash_file_blake3(&final_path)
        .await
        .map(|d| d.blake3_hex)
        .unwrap_or_default();
    let _ = on_received
        .send(ResumeReceivedFile {
            file_name: final_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or(safe_name),
            path: final_path,
            bytes: req.total_bytes,
            resumed_from: start_offset,
            blake3_hex,
        })
        .await;

    Ok(())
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
            });
        }
        "fresh" | "resume" => {}
        other => {
            anyhow::bail!("resume server rejected transfer: {other}");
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
            break;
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
    let snap = stats.snapshot();
    Ok(ResumeSendResult {
        resumed_from: ack.offset,
        bytes_sent_this_attempt: sent_this,
        total_bytes,
        skipped_identical: false,
        average_bps: snap.average_bps,
    })
}
