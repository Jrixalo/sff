use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use sff_core::bug_report::{generate_bug_report, new_issue_url};
use sff_core::device_cert::DeviceIdentity;
use sff_core::dir_transfer::{
    DirTransferOptions, DirTransferStore, RetryPolicy, SenderTransferStore, SymlinkPolicy,
    cancel_remote_directory_transfer, send_directory_resumable,
};
use sff_core::env_detect::{
    DesktopEnv, detect_desktop_env, detect_distro, detect_file_managers, detect_install_kind,
};
use sff_core::fast_mode::{
    DEFAULT_FAST_PORT, DEFAULT_STREAMS, FastEvent, send_file_parallel, send_text_fast,
    start_fast_server_with_state,
};
use sff_core::identity::{APP_ID, DEFAULT_PORT, FULL_NAME, SHORT_NAME, cache_dir, config_dir, data_dir};
use sff_core::integrity::{ConflictPolicy, hash_file_blake3};
use sff_core::localsend::model::discovery::ProtocolType;
use sff_core::logging::{SffLogLayer, clear_logs, default_log_dir, read_recent_logs};
use sff_core::net_diag::{FirewallStatus, collect_diagnostics};
use sff_core::peers::{PeerStore, is_valid_hex_fingerprint, parse_peer_addr};
use sff_core::protocol::{
    ReceiveServerOptions, SendOptions, discover_peers_v2, local_share_urls_with_ipv6,
    send_files_v2, start_receive_server, start_share_server,
};
use sff_core::resume::{
    DEFAULT_RESUME_PORT, ResumeStore, send_file_resumable, start_resume_server_on,
};
use sff_core::settings::Settings;
use sff_core::sidecar_tls::{
    DEFAULT_MANIFEST_SEGMENT_ENTRIES, SidecarAuthConfig, SidecarLimits,
};
use sff_core::stats::{format_bytes_mb, format_eta, format_speed_mbps};
use sff_core::sysinfo::collect_system_info;
use sff_core::updater::{
    UpdateStatus, apply_cli_tarball_update, check_for_update, download_and_verify_asset,
    matching_cli_asset_name, upgrade_guidance,
};
use std::io::{self, Write};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, mpsc};
use tracing_subscriber::prelude::*;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ConflictArg {
    SkipIdentical,
    AutoRename,
    Overwrite,
}

impl From<ConflictArg> for ConflictPolicy {
    fn from(value: ConflictArg) -> Self {
        match value {
            ConflictArg::SkipIdentical => ConflictPolicy::SkipIdentical,
            ConflictArg::AutoRename => ConflictPolicy::AutoRename,
            ConflictArg::Overwrite => ConflictPolicy::Overwrite,
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "sff",
    about = format!("{FULL_NAME} ({SHORT_NAME}) — fast serverless LAN transfers (Protocol v2.2)"),
    version
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Show detected LAN interfaces, filtered bridges, firewall status, and device fingerprint.
    Diag {
        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Show or regenerate this device's self-signed TLS identity & SHA-256 fingerprint.
    Id {
        /// Generate a brand new RSA-2048 self-signed certificate.
        #[arg(long)]
        regenerate: bool,
    },
    /// Compute the streaming BLAKE3 digest of a file.
    Hash {
        /// Path to the file to hash.
        file: PathBuf,
    },
    /// Manage pinned, remembered, and trusted peers, and run UDP multicast discovery.
    Peers {
        #[command(subcommand)]
        action: PeerCommands,
    },
    /// Inspect or clean interrupted resumable `.sff.part` transfers.
    Resume {
        #[command(subcommand)]
        action: ResumeCommands,
    },
    /// Send an instant UTF-8 text or clipboard snippet via experimental mTLS `sff-v1`.
    Text {
        /// Target peer alias, fingerprint prefix, IPv4, or [IPv6]:port.
        target: String,
        /// Message text to deliver.
        message: String,
        /// Override `sff-v1` port on the target peer (defaults to target's explicit port or 53319).
        #[arg(long)]
        fast_port: Option<u16>,
        /// Optional PIN required by the receiving peer.
        #[arg(long)]
        pin: Option<String>,
        /// Expected SHA-256 fingerprint of the target peer for TLS pinning.
        #[arg(long)]
        fingerprint: Option<String>,
        /// Allow unpinned TOFU TLS connection when target has no stored SHA-256 fingerprint.
        #[arg(long)]
        allow_unpinned: bool,
    },
    /// Install `.desktop`, SVG icon, `systemd --user` service, and detected file-manager actions (no sudo).
    InstallDesktop {
        /// Install both Nautilus and Dolphin actions regardless of detected desktop environment.
        #[arg(long)]
        all_de: bool,
        /// Skip GUI launchers, icons, and file-manager actions (install `sff.service` only).
        #[arg(long)]
        cli_only: bool,
        /// Optional install prefix used to resolve `sff` and `sff-gui` paths (defaults to current exe dir or ~/.local).
        #[arg(long)]
        prefix: Option<PathBuf>,
    },
    /// Check for new GitHub releases and update `~/.local/bin/sff` (SHA-256 verified).
    Update {
        /// Only check for updates without downloading or installing.
        #[arg(long)]
        check: bool,
        /// Skip the confirmation prompt before replacing `~/.local/bin/sff`.
        #[arg(long, short = 'y')]
        yes: bool,
        /// Output machine-readable JSON (implies --check).
        #[arg(long)]
        json: bool,
    },
    /// Display OS, desktop, install method, hardware, and firewall summary.
    Sysinfo {
        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,
        /// Include LAN IP addresses (redacted by default).
        #[arg(long)]
        include_network: bool,
    },
    /// View or clear automatic WARN/ERROR diagnostic logs (user files never logged).
    Logs {
        /// Number of recent lines to display.
        #[arg(long, default_value_t = 100)]
        tail: usize,
        /// Delete persisted log files.
        #[arg(long)]
        clear: bool,
        /// Do not mask LAN IP addresses and peer aliases when displaying.
        #[arg(long)]
        include_network: bool,
    },
    /// Generate a redacted Markdown bug report ready to copy or submit manually.
    BugReport {
        /// Write the Markdown report to a file instead of stdout.
        #[arg(long)]
        output: Option<PathBuf>,
        /// Include LAN IP addresses and peer aliases (redacted by default).
        #[arg(long)]
        include_network: bool,
    },
    /// Run the dual-stack Protocol v2.2 receive daemon (`systemd --user` friendly).
    Serve {
        /// TCP/UDP discovery and transfer port.
        #[arg(long, default_value_t = DEFAULT_PORT)]
        port: u16,
        /// Optional network interface name to pin multicast discovery to (e.g. wlp194s0).
        #[arg(long)]
        interface: Option<String>,
        /// Default directory for received files (defaults to ~/Downloads).
        #[arg(long)]
        save_dir: Option<PathBuf>,
        /// Conflict handling policy for existing filenames.
        #[arg(long, value_enum, default_value_t = ConflictArg::AutoRename)]
        conflict: ConflictArg,
        /// Optional PIN required from senders.
        #[arg(long)]
        pin: Option<String>,
        /// Use plain HTTP instead of HTTPS/mTLS.
        #[arg(long)]
        http: bool,
        /// Disable UDP multicast discovery listener.
        #[arg(long)]
        no_multicast: bool,
        /// Auto-accept incoming transfers from all senders (not just trusted peers).
        #[arg(long, short = 'y')]
        yes: bool,
        /// [Experimental, disabled by default] Enable the mTLS offset-based resumable listener on this TCP port.
        #[arg(long)]
        resume_port: Option<u16>,
        /// [Experimental, disabled by default] Enable the mTLS `sff-v1` fast mode listener (parallel streams, folder batch, instant text).
        #[arg(long)]
        fast_port: Option<u16>,
        /// Explicit bind IP address for experimental sidecar listeners (e.g. 127.0.0.1 or ::1 for isolated local testing).
        #[arg(long)]
        sidecar_bind: Option<IpAddr>,
        /// Maximum accepted individual file size in GiB for experimental sidecars (default 1024 = 1 TiB).
        #[arg(long, default_value_t = 1024)]
        max_file_gib: u64,
    },
    /// Share files over the Protocol v2.2 browser reverse-transfer (download) URL.
    Share {
        /// Files to offer for download via browser or curl.
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// Port to bind (0 picks an ephemeral port).
        #[arg(long, default_value_t = DEFAULT_PORT)]
        port: u16,
        /// Optional network interface name to advertise (e.g. wlp194s0).
        #[arg(long)]
        interface: Option<String>,
        /// Optional PIN required by browser clients.
        #[arg(long)]
        pin: Option<String>,
        /// Use plain HTTP instead of HTTPS (convenient for browsers without cert warnings).
        #[arg(long)]
        http: bool,
    },
    /// Send files to a peer by alias, pinned name, fingerprint prefix, or IP[:port].
    Send {
        /// Target peer alias, fingerprint prefix, IPv4, or [IPv6]:port.
        target: String,
        /// Files to transfer.
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// Fallback destination port when target omits a port.
        #[arg(long, default_value_t = DEFAULT_PORT)]
        port: u16,
        /// Optional interface label shown in live telemetry.
        #[arg(long)]
        interface: Option<String>,
        /// Optional PIN required by the receiver.
        #[arg(long)]
        pin: Option<String>,
        /// Expected peer certificate SHA-256 fingerprint (uppercase hex).
        #[arg(long)]
        fingerprint: Option<String>,
        /// Force plain HTTP instead of HTTPS.
        #[arg(long)]
        http: bool,
        /// Disable automatic HTTP fallback if HTTPS is unreachable.
        #[arg(long)]
        no_http_fallback: bool,
        /// [Experimental] Send via SFF's mTLS offset-based resumable listener on this port (e.g. 53318).
        #[arg(long)]
        resume_port: Option<u16>,
        /// [Experimental] Send via mTLS `sff-v1` fast mode listener (parallel streams / batched folders).
        #[arg(long)]
        fast_port: Option<u16>,
        /// Parallel TCP stream count for large files in `sff-v1` fast mode.
        #[arg(long, default_value_t = DEFAULT_STREAMS)]
        streams: usize,
        /// Optional persistent transfer ID for resumable directory transfers (`--fast-port`).
        #[arg(long)]
        transfer_id: Option<String>,
        /// Maximum manifest entries per streamed segment for large directory transfers (default 10000).
        #[arg(long, default_value_t = DEFAULT_MANIFEST_SEGMENT_ENTRIES)]
        segment_size: usize,
        /// Maximum automatic retries per file on transient connection drops (`--fast-port` directory engine).
        #[arg(long, default_value_t = 5)]
        max_retries: u32,
        /// Maximum bounded adaptive worker streams for `--fast-port` directory transfers (1..=8).
        #[arg(long)]
        workers: Option<usize>,
        /// Reject symlinks instead of skipping them during directory transfers.
        #[arg(long)]
        reject_symlinks: bool,
    },
}

#[derive(Debug, Subcommand)]
enum PeerCommands {
    /// List remembered, pinned, and trusted peers.
    List,
    /// Pin a peer by alias, fingerprint, or manual IP[:port].
    Pin {
        target: String,
        #[arg(long)]
        alias: Option<String>,
        #[arg(long)]
        port: Option<u16>,
        #[arg(long)]
        fingerprint: Option<String>,
        #[arg(long, conflicts_with = "https")]
        http: bool,
        #[arg(long, conflicts_with = "http")]
        https: bool,
    },
    /// Remove the pin flag from a peer.
    Unpin { target: String },
    /// Trust a verified peer (requires SHA-256 fingerprint), optionally enabling auto-accept and a per-device save folder.
    Trust {
        target: String,
        /// Automatically accept incoming files from this trusted peer.
        #[arg(long)]
        auto_accept: bool,
        /// Dedicated save folder for files sent by this peer.
        #[arg(long)]
        save_dir: Option<PathBuf>,
    },
    /// Revoke trust and auto-accept for a peer.
    Untrust { target: String },
    /// Broadcast UDP multicast (224.0.0.167 / ff12::fd3a:e420) and discover LAN peers.
    Discover {
        #[arg(long, default_value_t = DEFAULT_PORT)]
        port: u16,
        #[arg(long)]
        interface: Option<String>,
        #[arg(long, default_value_t = 3)]
        timeout: u64,
        #[arg(long)]
        http: bool,
        #[arg(long)]
        no_http_fallback: bool,
    },
}

#[derive(Debug, Subcommand)]
enum ResumeCommands {
    /// List paused/resumable single-file and directory transfer checkpoints.
    List,
    /// Remove stale/expired entries (or delete all partial files and checkpoints with --delete-files).
    Clean {
        #[arg(long)]
        delete_files: bool,
        /// Only prune expired directory transfer checkpoints.
        #[arg(long)]
        expired_only: bool,
    },
    /// Cancel a persistent directory transfer checkpoint locally (and optionally on a remote peer).
    Cancel {
        /// Persistent transfer ID to cancel.
        transfer_id: String,
        /// Delete partial `.sff.part` files and segment journals.
        #[arg(long)]
        delete_files: bool,
        /// Optional remote peer target (alias, IP, or [IPv6]:port) to also cancel over mTLS.
        #[arg(long)]
        target: Option<String>,
        /// Remote `sff-v1` fast port when cancelling remotely.
        #[arg(long)]
        fast_port: Option<u16>,
        /// Optional PIN for remote cancellation.
        #[arg(long)]
        pin: Option<String>,
        /// Expected SHA-256 fingerprint for remote TLS pinning.
        #[arg(long)]
        fingerprint: Option<String>,
    },
}

fn resolve_config_dir() -> Result<PathBuf> {
    config_dir().context("could not determine config directory")
}

fn resolve_data_dir() -> Result<PathBuf> {
    data_dir().context("could not determine data directory")
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

fn resolve_text_target(
    target: &str,
    explicit_fast_port: Option<u16>,
    fingerprint: Option<String>,
    store: &PeerStore,
) -> Result<(String, u16, Option<String>)> {
    if let Some(fp) = &fingerprint
        && !is_valid_hex_fingerprint(fp)
    {
        anyhow::bail!(
            "invalid --fingerprint '{fp}': must be at least 8 ASCII hex digits"
        );
    }
    if let Some(peer) = store.resolve(target) {
        return Ok((
            peer.ip.clone(),
            explicit_fast_port.unwrap_or(DEFAULT_FAST_PORT),
            fingerprint.or_else(|| peer.fingerprint.clone()),
        ));
    }
    let (ip, parsed_port) = parse_peer_addr(target, DEFAULT_FAST_PORT)?;
    let port = explicit_fast_port.unwrap_or(parsed_port);
    let resolved_fp = fingerprint.or_else(|| store.resolve(&ip).and_then(|p| p.fingerprint.clone()));
    Ok((ip, port, resolved_fp))
}

struct CliProgressThrottle {
    interval: Duration,
    last_emit: Option<Instant>,
}

impl CliProgressThrottle {
    fn new(interval: Duration) -> Self {
        Self {
            interval,
            last_emit: None,
        }
    }

    /// Returns `true` when progress should be printed: always emits on the final update
    /// (`done >= total`) or once at least `interval` has elapsed since the previous emit.
    fn should_emit_at(&mut self, done: u64, total: u64, now: Instant) -> bool {
        if done >= total
            || self
                .last_emit
                .is_none_or(|prev| now.duration_since(prev) >= self.interval)
        {
            self.last_emit = Some(now);
            true
        } else {
            false
        }
    }
}

fn validate_cli_send_paths(
    paths: &[PathBuf],
    fast_port: Option<u16>,
    resume_port: Option<u16>,
) -> Result<()> {
    for path in paths {
        let meta = std::fs::metadata(path)
            .with_context(|| format!("cannot read path '{}'", path.display()))?;
        if meta.is_dir() && fast_port.is_none() {
            if resume_port.is_some() {
                anyhow::bail!(
                    "'{}' is a directory; --resume-port transfers individual files. Send files individually, archive the folder first (e.g. tar), or use experimental --fast-port {DEFAULT_FAST_PORT} for recursive folder batching.",
                    path.display()
                );
            }
            anyhow::bail!(
                "'{}' is a directory; standard Protocol v2 `sff send` transfers files individually (e.g. `sff send <target> {}/*`), or archive the folder first, or use experimental `sff send --fast-port {DEFAULT_FAST_PORT} <target> {}` for recursive folder batching.",
                path.display(),
                path.display(),
                path.display()
            );
        }
    }
    Ok(())
}

fn escape_desktop_exec_path(path: &std::path::Path) -> String {
    // Per the XDG Desktop Entry Specification, literal '%' must be escaped as '%%'
    // so it is never interpreted as a field code (%f, %u, etc.).
    let raw = path.display().to_string().replace('%', "%%");
    let needs_quotes = raw
        .chars()
        .any(|c| matches!(c, ' ' | '\t' | '\n' | '"' | '\'' | '\\' | '>' | '<' | '~' | '|' | '&' | ';' | '$' | '*' | '?' | '#' | '(' | ')' | '`'));
    if !needs_quotes {
        return raw;
    }
    let mut escaped = String::with_capacity(raw.len() + 2);
    escaped.push('"');
    for ch in raw.chars() {
        match ch {
            '"' | '`' | '$' | '\\' => {
                escaped.push('\\');
                escaped.push(ch);
            }
            _ => escaped.push(ch),
        }
    }
    escaped.push('"');
    escaped
}

fn escape_systemd_exec_path(path: &std::path::Path) -> String {
    let raw = path.display().to_string();
    if !raw.contains([' ', '\t', '"', '\\', '%']) {
        return raw;
    }
    let mut escaped = String::with_capacity(raw.len() + 2);
    escaped.push('"');
    for ch in raw.chars() {
        match ch {
            '"' | '\\' => {
                escaped.push('\\');
                escaped.push(ch);
            }
            '%' => escaped.push_str("%%"),
            _ => escaped.push(ch),
        }
    }
    escaped.push('"');
    escaped
}

fn resolve_install_bin_dir(prefix: Option<&std::path::Path>) -> PathBuf {
    if let Some(pref) = prefix {
        return pref.join("bin");
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(parent) = exe.parent()
    {
        return parent.to_path_buf();
    }
    dirs::home_dir()
        .map(|h| h.join(".local/bin"))
        .unwrap_or_else(|| PathBuf::from("/usr/local/bin"))
}

fn render_service_file(sff_bin: &std::path::Path) -> String {
    let template = include_str!("../../../packaging/sff.service");
    let exec_start = format!("ExecStart={} serve", escape_systemd_exec_path(sff_bin));
    template.replace("ExecStart=%h/.local/bin/sff serve", &exec_start)
}

fn render_main_desktop_file(sff_gui_bin: &std::path::Path) -> String {
    let template = include_str!("../../../packaging/io.github.jrixalo.sff.desktop");
    let exec_line = format!("Exec={} %U", escape_desktop_exec_path(sff_gui_bin));
    template.replace("Exec=sff-gui %U", &exec_line)
}

fn render_dolphin_desktop_file(sff_gui_bin: &std::path::Path) -> String {
    let template = include_str!("../../../packaging/sff-send.desktop");
    let exec_line = format!("Exec={} %F", escape_desktop_exec_path(sff_gui_bin));
    template.replace("Exec=sff-gui %F", &exec_line)
}

fn render_nautilus_script(sff_gui_bin: &std::path::Path) -> String {
    let template = include_str!("../../../packaging/nautilus-send-with-sff.sh");
    let quoted_bin = format!("'{}'", sff_gui_bin.display().to_string().replace('\'', "'\\''"));
    template.replace("SFF_GUI_HINT=\"\"", &format!("SFF_GUI_HINT={quoted_bin}"))
}

fn run_best_effort(program: &str, args: &[&str]) {
    let _ = std::process::Command::new(program)
        .args(args)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
}

fn default_save_dir() -> PathBuf {
    dirs::download_dir()
        .or_else(dirs::home_dir)
        .unwrap_or_else(|| PathBuf::from("."))
}

async fn wait_for_shutdown_signal() -> Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate())
            .context("failed to install SIGTERM signal handler")?;
        tokio::select! {
            res = tokio::signal::ctrl_c() => {
                res?;
            }
            _ = sigterm.recv() => {}
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await?;
        Ok(())
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let settings = config_dir()
        .map(|d| Settings::load(&d))
        .unwrap_or_default();

    let fmt_layer = tracing_subscriber::fmt::layer()
        .with_writer(std::io::stderr)
        .with_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        );
    if let Some(log_dir) = default_log_dir() {
        let (file_layer, _handle) = SffLogLayer::new(
            log_dir,
            settings.error_logging_enabled,
            settings.redact_network_details,
        );
        tracing_subscriber::registry()
            .with(fmt_layer)
            .with(file_layer)
            .init();
    } else {
        tracing_subscriber::registry().with(fmt_layer).init();
    }

    let cli = Cli::parse();

    match cli.command {
        Commands::Diag { json } => {
            let report = collect_diagnostics();
            let id_opt = resolve_config_dir()
                .ok()
                .and_then(|cfg| DeviceIdentity::load_or_create(&cfg, false).ok());
            if json {
                let mut val = serde_json::to_value(&report)?;
                if let Some(obj) = val.as_object_mut() {
                    obj.insert(
                        "alias".to_string(),
                        serde_json::json!(id_opt.as_ref().map(|i| &i.alias)),
                    );
                    obj.insert(
                        "fingerprint".to_string(),
                        serde_json::json!(id_opt.as_ref().map(|i| &i.fingerprint)),
                    );
                }
                println!("{}", serde_json::to_string_pretty(&val)?);
                return Ok(());
            }

            println!("{SHORT_NAME} ({FULL_NAME}) — {APP_ID}");
            println!(
                "Port: {} (experimental sidecars disabled by default; opt-in --resume-port {DEFAULT_RESUME_PORT} / --fast-port {DEFAULT_FAST_PORT})",
                report.port
            );
            if let Some(id) = id_opt {
                println!("Alias: {}  SHA-256: {}", id.alias, id.fingerprint);
            }
            println!("\nLAN interfaces:");
            if report.lan_interfaces.is_empty() {
                println!("  (none detected)");
            } else {
                for iface in &report.lan_interfaces {
                    println!(
                        "  {}  IPv4: [{}]  IPv6: {}",
                        iface.name,
                        iface.ipv4.join(", "),
                        iface.ipv6.len()
                    );
                }
            }
            if !report.ignored_interfaces.is_empty() {
                let names: Vec<_> = report
                    .ignored_interfaces
                    .iter()
                    .map(|i| i.name.as_str())
                    .collect();
                println!("Filtered bridges/virtual: {}", names.join(", "));
            }
            println!("\nFirewall:");
            match &report.firewall {
                FirewallStatus::Firewalld {
                    tcp_open,
                    udp_open,
                    fix_command,
                    ..
                } => {
                    println!("  firewalld active (tcp={tcp_open:?}, udp={udp_open:?})");
                    if tcp_open != &Some(true) || udp_open != &Some(true) {
                        println!("  Fix: {fix_command}");
                    }
                }
                FirewallStatus::Ufw {
                    active,
                    tcp_open,
                    udp_open,
                    status_note,
                    fix_command,
                    ..
                } => {
                    println!(
                        "  ufw active={active} (tcp_open={tcp_open:?}, udp_open={udp_open:?})"
                    );
                    if let Some(note) = status_note {
                        println!("  Note: {note}");
                    }
                    if *active && (*tcp_open != Some(true) || *udp_open != Some(true)) {
                        println!("  Fix: {fix_command}");
                    }
                }
                FirewallStatus::Nftables { fix_command, .. } => {
                    println!("  nftables active\n  Note: {fix_command}");
                }
                FirewallStatus::NoneDetected => {
                    println!("  none detected (or inactive)");
                }
            }
        }
        Commands::Id { regenerate } => {
            let id = DeviceIdentity::load_or_create(&resolve_config_dir()?, regenerate)?;
            println!("App ID:      {APP_ID}");
            println!("Alias:       {}", id.alias);
            println!("Model:       {}", id.device_model);
            println!("SHA-256:     {}", id.fingerprint);
            println!("Identity:    {}", id.identity_dir.display());
        }
        Commands::Hash { file } => {
            let digest = hash_file_blake3(&file).await?;
            println!(
                "{}  {} ({})",
                digest.blake3_hex,
                file.display(),
                format_bytes_mb(digest.bytes)
            );
        }
        Commands::Peers { action } => {
            let mut store = PeerStore::load(&resolve_data_dir()?)?;
            match action {
                PeerCommands::List => {
                    if store.peers.is_empty() {
                        println!(
                            "No peers recorded yet. Run `sff peers discover` or `sff peers pin <ip>`."
                        );
                    } else {
                        for p in &store.peers {
                            let flags = format!(
                                "{}{}{}",
                                if p.pinned { "PIN " } else { "" },
                                if p.trusted { "TRUST " } else { "" },
                                if p.auto_accept { "AUTO" } else { "" }
                            );
                            let fp = p
                                .fingerprint
                                .as_deref()
                                .map(|s| truncate_chars(s, 12))
                                .unwrap_or_else(|| "-".to_string());
                            let dir = p
                                .save_dir
                                .as_deref()
                                .map(|d| format!(" dir:{}", d.display()))
                                .unwrap_or_default();
                            println!(
                                "[{flags:14}] {:18} {:>15}:{:<5} {:5} fp:{fp}{dir}",
                                p.alias,
                                p.ip,
                                p.port,
                                p.protocol.as_str()
                            );
                        }
                    }
                }
                PeerCommands::Pin {
                    target,
                    alias,
                    port,
                    fingerprint,
                    http,
                    https,
                } => {
                    let explicit_proto = if http {
                        Some(ProtocolType::Http)
                    } else if https {
                        Some(ProtocolType::Https)
                    } else {
                        None
                    };
                    let rec = store.pin_with_overrides(
                        &target,
                        port,
                        DEFAULT_PORT,
                        alias,
                        explicit_proto,
                        fingerprint,
                    )?;
                    store.save()?;
                    println!(
                        "Pinned {} ({}:{}, {})",
                        rec.alias,
                        rec.ip,
                        rec.port,
                        rec.protocol.as_str()
                    );
                }
                PeerCommands::Unpin { target } => {
                    if store.unpin(&target) {
                        store.save()?;
                        println!("Unpinned '{target}'");
                    } else {
                        anyhow::bail!("peer '{target}' not found");
                    }
                }
                PeerCommands::Trust {
                    target,
                    auto_accept,
                    save_dir,
                } => {
                    let rec = store.set_trust(&target, auto_accept, save_dir)?;
                    store.save()?;
                    println!(
                        "Trusted {} (auto_accept={}, save_dir={})",
                        rec.alias,
                        rec.auto_accept,
                        rec.save_dir
                            .as_deref()
                            .map(|d| d.display().to_string())
                            .unwrap_or_else(|| "default".to_string())
                    );
                }
                PeerCommands::Untrust { target } => {
                    if store.untrust(&target) {
                        store.save()?;
                        println!("Removed trust from '{target}'");
                    } else {
                        anyhow::bail!("peer '{target}' not found");
                    }
                }
                PeerCommands::Discover {
                    port,
                    interface,
                    timeout,
                    http,
                    no_http_fallback,
                } => {
                    let id = DeviceIdentity::load_or_create(&resolve_config_dir()?, false)?;
                    let proto = if http {
                        ProtocolType::Http
                    } else {
                        ProtocolType::Https
                    };
                    println!(
                        "Discovering peers on 224.0.0.167:{port} (+ IPv6 ff12::fd3a:e420) for {timeout}s..."
                    );
                    let found = discover_peers_v2(
                        &id,
                        port,
                        proto,
                        interface.as_deref(),
                        !no_http_fallback,
                        Duration::from_secs(timeout),
                        &mut store,
                    )
                    .await?;
                    store.save()?;
                    if found.is_empty() {
                        println!("No peers answered. Try `sff diag` or `sff send <ip> <file>`.");
                    } else {
                        for p in found {
                            println!(
                                "Found {} ({}:{}, {})",
                                p.alias,
                                p.ip,
                                p.port,
                                p.protocol.as_str()
                            );
                        }
                    }
                }
            }
        }
        Commands::Resume { action } => {
            let data = resolve_data_dir()?;
            let mut store = ResumeStore::load(&data)?;
            let dir_rx_store = DirTransferStore::new(&data);
            let dir_tx_store = SenderTransferStore::new(&data);
            match action {
                ResumeCommands::List => {
                    let rx_dirs = dir_rx_store.list_transfers();
                    let tx_dirs = dir_tx_store.list();
                    if store.entries.is_empty() && rx_dirs.is_empty() && tx_dirs.is_empty() {
                        println!("No interrupted transfers saved.");
                    } else {
                        if !store.entries.is_empty() {
                            println!("Single-file resume entries:");
                            for e in &store.entries {
                                let pct = if e.total_bytes > 0 {
                                    (e.bytes_received as f64 / e.total_bytes as f64) * 100.0
                                } else {
                                    0.0
                                };
                                println!(
                                    "  {pct:5.1}%  {}/{}  {}  part:{}",
                                    format_bytes_mb(e.bytes_received),
                                    format_bytes_mb(e.total_bytes),
                                    e.file_name,
                                    e.part_path.display()
                                );
                            }
                        }
                        if !rx_dirs.is_empty() {
                            println!("Directory receive checkpoints:");
                            for cp in &rx_dirs {
                                let active_note = cp
                                    .active_file
                                    .as_ref()
                                    .map(|a| {
                                        format!(
                                            " active:{} ({}/{})",
                                            a.rel_path,
                                            format_bytes_mb(a.bytes_received),
                                            format_bytes_mb(a.total_bytes)
                                        )
                                    })
                                    .unwrap_or_default();
                                println!(
                                    "  {}  [{:?}]  files:{} skipped:{} dirs:{} committed:{} seg:{}{}",
                                    cp.transfer_id,
                                    cp.state,
                                    cp.files_committed,
                                    cp.files_skipped,
                                    cp.directories_created,
                                    format_bytes_mb(cp.bytes_committed),
                                    cp.next_expected_segment,
                                    active_note
                                );
                            }
                        }
                        if !tx_dirs.is_empty() {
                            println!("Directory send checkpoints:");
                            for cp in &tx_dirs {
                                println!(
                                    "  {}  [{:?}]  target:{}  files:{} skipped:{} sent:{}",
                                    cp.transfer_id,
                                    cp.state,
                                    cp.target_addr,
                                    cp.files_sent,
                                    cp.files_skipped,
                                    format_bytes_mb(cp.bytes_transferred),
                                );
                            }
                        }
                    }
                }
                ResumeCommands::Clean {
                    delete_files,
                    expired_only,
                } => {
                    let removed_single = if expired_only {
                        0
                    } else {
                        let r = store.clean(delete_files);
                        store.save()?;
                        r
                    };
                    let removed_rx = dir_rx_store.clean(delete_files, expired_only);
                    let removed_tx = dir_tx_store.clean(delete_files, expired_only);
                    println!(
                        "Cleaned {removed_single} single-file entr{}, {removed_rx} receive checkpoint(s), and {removed_tx} send checkpoint(s).",
                        if removed_single == 1 { "y" } else { "ies" }
                    );
                }
                ResumeCommands::Cancel {
                    transfer_id,
                    delete_files,
                    target,
                    fast_port,
                    pin,
                    fingerprint,
                } => {
                    let mut touched = false;
                    if dir_rx_store
                        .cancel_transfer(&transfer_id, None, delete_files)
                        .await
                        .is_ok()
                    {
                        println!("Cancelled local receive checkpoint {transfer_id}.");
                        touched = true;
                    }
                    if dir_tx_store.cancel_local(&transfer_id)? {
                        println!("Cancelled local send checkpoint {transfer_id}.");
                        touched = true;
                    }
                    if let Some(target_str) = target {
                        let id = DeviceIdentity::load_or_create(&resolve_config_dir()?, false)?;
                        let peers = PeerStore::load(&data)?;
                        let (ip, dest_port, expected_fp) =
                            resolve_text_target(&target_str, fast_port, fingerprint, &peers)?;
                        let addr =
                            format!("{}:{dest_port}", sff_core::protocol::format_url_host(&ip));
                        cancel_remote_directory_transfer(
                            &id,
                            &addr,
                            expected_fp.as_deref(),
                            pin.as_deref(),
                            &transfer_id,
                            delete_files,
                        )
                        .await?;
                        println!("Cancelled remote transfer {transfer_id} on {addr}.");
                        touched = true;
                    }
                    if !touched {
                        anyhow::bail!("no checkpoint found for transfer_id '{transfer_id}'");
                    }
                }
            }
        }
        Commands::Text {
            target,
            message,
            fast_port,
            pin,
            fingerprint,
            allow_unpinned,
        } => {
            let id = DeviceIdentity::load_or_create(&resolve_config_dir()?, false)?;
            let store = PeerStore::load(&resolve_data_dir()?)?;
            let (ip, dest_port, expected_fp) =
                resolve_text_target(&target, fast_port, fingerprint, &store)?;
            if expected_fp.is_none() && !allow_unpinned {
                anyhow::bail!(
                    "refusing unpinned text/clipboard send to {target}: pass --fingerprint <SHA256>, pin/discover the peer first, or pass --allow-unpinned explicitly"
                );
            }
            if expected_fp.is_none() {
                eprintln!(
                    "Warning: sending text/clipboard over unpinned TLS (TOFU); destination identity is not verified."
                );
            }
            let addr = format!("{}:{dest_port}", sff_core::protocol::format_url_host(&ip));
            send_text_fast(
                &id,
                &addr,
                expected_fp.as_deref(),
                pin.as_deref(),
                &id.alias,
                &message,
            )
            .await?;
            println!(
                "Sent instant text ({} bytes) over mTLS to {addr}",
                message.len()
            );
        }
        Commands::InstallDesktop {
            all_de,
            cli_only,
            prefix,
        } => {
            let data_home = dirs::data_dir().context("could not resolve XDG data directory")?;
            let config_home =
                dirs::config_dir().context("could not resolve XDG config directory")?;
            let apps = data_home.join("applications");
            let icons = data_home.join("icons/hicolor/scalable/apps");
            let systemd = config_home.join("systemd/user");

            let bin_dir = resolve_install_bin_dir(prefix.as_deref());
            let sff_bin = bin_dir.join("sff");
            let sff_gui_bin = bin_dir.join("sff-gui");

            let distro = detect_distro();
            let de = detect_desktop_env();
            let fms = detect_file_managers();
            let has_nautilus =
                all_de || de == DesktopEnv::Gnome || fms.iter().any(|f| f == "nautilus");
            let has_dolphin =
                all_de || de == DesktopEnv::Kde || fms.iter().any(|f| f == "dolphin");

            std::fs::create_dir_all(&systemd)?;
            let service_dst = systemd.join("sff.service");
            std::fs::write(&service_dst, render_service_file(&sff_bin))?;

            println!(
                "Detected: {} | Desktop: {} | File managers: {}",
                distro.pretty_name,
                de.as_str(),
                if fms.is_empty() {
                    "none".to_string()
                } else {
                    fms.join(", ")
                }
            );
            println!("Installed user desktop integration (no sudo):");
            println!("  {}", service_dst.display());

            if !cli_only {
                std::fs::create_dir_all(&apps)?;
                std::fs::create_dir_all(&icons)?;

                let desktop_dst = apps.join("io.github.jrixalo.sff.desktop");
                let icon_dst = icons.join("io.github.jrixalo.sff.svg");
                std::fs::write(&desktop_dst, render_main_desktop_file(&sff_gui_bin))?;
                std::fs::write(&icon_dst, include_str!("../../../assets/sff-mark.svg"))?;
                println!("  {}", desktop_dst.display());
                println!("  {}", icon_dst.display());

                if has_nautilus {
                    let nautilus = data_home.join("nautilus/scripts");
                    std::fs::create_dir_all(&nautilus)?;
                    let nautilus_dst = nautilus.join("Send with SFF");
                    std::fs::write(&nautilus_dst, render_nautilus_script(&sff_gui_bin))?;
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        std::fs::set_permissions(
                            &nautilus_dst,
                            std::fs::Permissions::from_mode(0o755),
                        )
                        .with_context(|| {
                            format!("failed to chmod 0755 {}", nautilus_dst.display())
                        })?;
                    }
                    println!("  {}", nautilus_dst.display());
                }

                if has_dolphin {
                    let dolphin = data_home.join("kio/servicemenus");
                    std::fs::create_dir_all(&dolphin)?;
                    let dolphin_dst = dolphin.join("sff-send.desktop");
                    std::fs::write(&dolphin_dst, render_dolphin_desktop_file(&sff_gui_bin))?;
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        std::fs::set_permissions(
                            &dolphin_dst,
                            std::fs::Permissions::from_mode(0o755),
                        )
                        .with_context(|| {
                            format!("failed to chmod 0755 {}", dolphin_dst.display())
                        })?;
                    }
                    println!("  {}", dolphin_dst.display());
                }

                if let Some(apps_str) = apps.to_str() {
                    run_best_effort("update-desktop-database", &[apps_str]);
                }
                let hicolor = data_home.join("icons/hicolor");
                if let Some(hc_str) = hicolor.to_str() {
                    run_best_effort("gtk-update-icon-cache", &["-q", "-t", "-f", hc_str]);
                }
                if de == DesktopEnv::Kde || has_dolphin {
                    run_best_effort("kbuildsycoca6", &["--noincremental"]);
                    run_best_effort("kbuildsycoca5", &["--noincremental"]);
                }
                if de == DesktopEnv::Cosmic {
                    println!(
                        "Note: COSMIC uses standard XDG .desktop launcher / Open With entries (installed above)."
                    );
                }
            } else {
                println!("Skipped GUI launchers and file-manager actions (--cli-only).");
            }

            run_best_effort("systemctl", &["--user", "daemon-reload"]);
            println!("Enable background daemon with: systemctl --user enable --now sff.service");
        }
        Commands::Update { check, yes, json } => {
            let c_dir = cache_dir().context("could not resolve cache directory")?;
            let current = env!("CARGO_PKG_VERSION");
            let kind = detect_install_kind();
            let status = check_for_update(current, &c_dir, None, true).await?;

            if json {
                let payload = match &status {
                    UpdateStatus::UpdateAvailable { current, release } => serde_json::json!({
                        "status": "update_available",
                        "current": current,
                        "latest": release.tag_name,
                        "url": release.html_url,
                        "install_kind": kind.as_str(),
                    }),
                    UpdateStatus::UpToDate { current } => serde_json::json!({
                        "status": "up_to_date",
                        "current": current,
                        "install_kind": kind.as_str(),
                    }),
                    UpdateStatus::Skipped { current, tag } => serde_json::json!({
                        "status": "skipped",
                        "current": current,
                        "latest": tag,
                    }),
                    UpdateStatus::NoReleasesPublished => serde_json::json!({
                        "status": "no_releases_published",
                        "current": current,
                    }),
                };
                println!("{}", serde_json::to_string_pretty(&payload)?);
                return Ok(());
            }

            match status {
                UpdateStatus::NoReleasesPublished => {
                    println!("SFF {current}: no published GitHub releases yet.");
                }
                UpdateStatus::UpToDate { current } => {
                    println!("SFF {current} is up to date.");
                }
                UpdateStatus::Skipped { current, tag } => {
                    println!("SFF {current} (latest {tag} is marked skipped).");
                }
                UpdateStatus::UpdateAvailable { current, release } => {
                    println!("Update available: {current} -> {}", release.tag_name);
                    println!("Release page: {}", release.html_url);
                    println!("{}", upgrade_guidance(&kind, &release.html_url));
                    if check || !kind.supports_self_update() {
                        return Ok(());
                    }
                    if !yes {
                        print!("Download, verify SHA-256, and replace current `sff` binary? [y/N] ");
                        io::stdout().flush()?;
                        let mut answer = String::new();
                        io::stdin().read_line(&mut answer)?;
                        if !matches!(answer.trim().to_lowercase().as_str(), "y" | "yes") {
                            println!("Update canceled.");
                            return Ok(());
                        }
                    }
                    let asset_name = matching_cli_asset_name();
                    let dl_dir = c_dir.join("updates");
                    let tarball = download_and_verify_asset(&release, &asset_name, &dl_dir).await?;
                    let exe = std::env::current_exe().context("could not locate current sff binary")?;
                    apply_cli_tarball_update(&tarball, &exe)?;
                    println!("Updated {} to {} (SHA-256 verified).", exe.display(), release.tag_name);
                }
            }
        }
        Commands::Sysinfo { json, include_network } => {
            let redact = !include_network;
            let info = collect_system_info(None, redact);
            if json {
                println!("{}", serde_json::to_string_pretty(&info)?);
            } else {
                println!("{}", info.summary_text());
            }
        }
        Commands::Logs { tail, clear, include_network } => {
            let log_dir = default_log_dir().context("could not resolve log directory")?;
            if clear {
                clear_logs(&log_dir)?;
                println!("Cleared logs in {}", log_dir.display());
            } else {
                let redact = !include_network;
                let lines = read_recent_logs(&log_dir, tail, redact);
                if lines.is_empty() {
                    println!("No WARN/ERROR entries recorded in {}", log_dir.display());
                } else {
                    for line in lines {
                        println!("{line}");
                    }
                }
            }
        }
        Commands::BugReport { output, include_network } => {
            let redact = !include_network;
            let info = collect_system_info(None, redact);
            let logs = default_log_dir()
                .map(|d| read_recent_logs(&d, 80, redact))
                .unwrap_or_default();
            let report = generate_bug_report(&info, &logs, redact);
            if let Some(path) = output {
                std::fs::write(&path, &report)
                    .with_context(|| format!("failed to write {}", path.display()))?;
                println!("Saved redacted bug report to {}", path.display());
                println!("Submit manually at: {}", new_issue_url(&format!("Bug report (SFF {})", info.sff_version)));
            } else {
                print!("{report}");
            }
        }
        Commands::Serve {
            port,
            interface,
            save_dir,
            conflict,
            pin,
            http,
            no_multicast,
            yes,
            resume_port,
            fast_port,
            sidecar_bind,
            max_file_gib,
        } => {
            if sidecar_bind.is_some() && resume_port.is_none() && fast_port.is_none() {
                eprintln!(
                    "Note: --sidecar-bind has no effect unless --resume-port or --fast-port is also enabled."
                );
            }
            let max_file_bytes = max_file_gib
                .max(1)
                .checked_mul(1024 * 1024 * 1024)
                .context("--max-file-gib value overflows u64 bytes")?;
            let mut sidecar_limits = SidecarLimits {
                max_file_bytes,
                ..SidecarLimits::default()
            };
            if sidecar_limits.max_transfer_bytes < max_file_bytes {
                sidecar_limits.max_transfer_bytes = max_file_bytes;
            }
            let id = Arc::new(DeviceIdentity::load_or_create(&resolve_config_dir()?, false)?);
            let data = resolve_data_dir()?;
            let store = Arc::new(Mutex::new(PeerStore::load(&data)?));
            let resume_store = Arc::new(Mutex::new(ResumeStore::load(&data)?));
            let protocol = if http {
                ProtocolType::Http
            } else {
                ProtocolType::Https
            };
            let dest_dir = save_dir.unwrap_or_else(default_save_dir);
            let conflict_policy: ConflictPolicy = conflict.into();
            let (recv_tx, mut recv_rx) = mpsc::channel(32);

            let server = start_receive_server(
                id.clone(),
                ReceiveServerOptions {
                    port,
                    protocol,
                    pin_interface: interface.clone(),
                    save_dir: dest_dir.clone(),
                    pin: pin.clone(),
                    enable_multicast: !no_multicast,
                    auto_accept: yes,
                    conflict_policy,
                },
                Some(store.clone()),
                Some(recv_tx),
            )
            .await?;

            let sidecar_auth = SidecarAuthConfig {
                identity: id.clone(),
                pin,
                auto_accept: yes,
                peer_store: Some(store),
            };

            let (res_rx_tx, mut res_rx_rx) = mpsc::channel(32);
            let resume_srv = if let Some(rport) = resume_port {
                Some(
                    start_resume_server_on(
                        sidecar_bind,
                        rport,
                        dest_dir.clone(),
                        conflict_policy,
                        sidecar_auth.clone(),
                        sidecar_limits.clone(),
                        resume_store,
                        res_rx_tx,
                    )
                    .await?,
                )
            } else {
                None
            };

            let (fast_tx, mut fast_rx) = mpsc::channel(32);
            let fast_srv = if let Some(fport) = fast_port {
                Some(
                    start_fast_server_with_state(
                        sidecar_bind,
                        fport,
                        dest_dir.clone(),
                        data.clone(),
                        conflict_policy,
                        sidecar_auth,
                        sidecar_limits,
                        fast_tx,
                    )
                    .await?,
                )
            } else {
                None
            };

            println!(
                "{SHORT_NAME} listening on port {} ({}, dual-stack IPv4/IPv6)",
                server.port,
                protocol.as_str()
            );
            println!("Alias:       {}", id.alias);
            println!("SHA-256:     {}", id.fingerprint);
            println!("Save dir:    {}", dest_dir.display());
            println!("Conflict:    {conflict:?}");
            println!("Auto-accept: {yes} (trusted peers with auto_accept are always accepted)");
            if let Some(rs) = &resume_srv {
                println!(
                    "Resume port: {} (bound {}, mTLS offset-based resume active)",
                    rs.port, rs.local_addr
                );
            }
            if let Some(fs) = &fast_srv {
                println!(
                    "Fast port:   {} (bound {}, mTLS sff-v1 parallel/batch/text active)",
                    fs.port, fs.local_addr
                );
            }
            for url in local_share_urls_with_ipv6(
                protocol,
                server.port,
                interface.as_deref(),
                server.is_ipv6_bound(),
            ) {
                println!("Address:     {url}");
            }
            if server.multicast.is_some() {
                println!("Multicast:   active (224.0.0.167 / ff12::fd3a:e420)");
            } else {
                println!("Multicast:   inactive");
            }
            println!("Press Ctrl+C to stop.");

            let printer = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        Some(f) = recv_rx.recv() => {
                            println!(
                                "RECEIVED {} ({}, from {}, blake3:{})",
                                f.path.display(),
                                format_bytes_mb(f.bytes),
                                f.sender_alias,
                                truncate_chars(&f.blake3_hex, 16)
                            );
                        }
                        Some(f) = res_rx_rx.recv() => {
                            println!(
                                "RECEIVED [resumed from {}] {} ({}, blake3:{})",
                                format_bytes_mb(f.resumed_from),
                                f.path.display(),
                                format_bytes_mb(f.bytes),
                                truncate_chars(&f.blake3_hex, 16)
                            );
                        }
                        Some(evt) = fast_rx.recv() => {
                            match evt {
                                FastEvent::Text { sender_alias, body } => {
                                    println!("TEXT [{sender_alias}]: {body}");
                                }
                                FastEvent::FileSaved { rel_path, bytes, blake3_hex, streams, .. } => {
                                    println!(
                                        "RECEIVED [sff-v1 {streams}x] {rel_path} ({}, blake3:{})",
                                        format_bytes_mb(bytes),
                                        truncate_chars(&blake3_hex, 16)
                                    );
                                }
                                FastEvent::DirTransferCompleted {
                                    transfer_id,
                                    files_committed,
                                    files_skipped,
                                    directories_created,
                                    bytes_committed,
                                } => {
                                    println!(
                                        "DIR COMPLETE [{transfer_id}]: {files_committed} file(s) ({}), {files_skipped} skipped, {directories_created} dir(s)",
                                        format_bytes_mb(bytes_committed)
                                    );
                                }
                            }
                        }
                        else => break,
                    }
                }
            });

            wait_for_shutdown_signal().await?;
            println!("\nShutting down...");
            if let Some(fs) = fast_srv {
                fs.stop().await;
            }
            if let Some(rs) = resume_srv {
                rs.stop().await;
            }
            server.stop().await;
            printer.abort();
        }
        Commands::Share {
            paths,
            port,
            interface,
            pin,
            http,
        } => {
            let id = Arc::new(DeviceIdentity::load_or_create(&resolve_config_dir()?, false)?);
            let protocol = if http {
                ProtocolType::Http
            } else {
                ProtocolType::Https
            };
            let share =
                start_share_server(id, &paths, port, protocol, interface.as_deref(), pin).await?;
            println!(
                "{SHORT_NAME} browser reverse-transfer ready ({} file(s), {}):",
                paths.len(),
                protocol.as_str()
            );
            for url in &share.urls {
                println!("  {url}");
            }
            if share.urls.is_empty() {
                println!("  {}://127.0.0.1:{}/", protocol.as_str(), share.port);
            }
            println!("Press Ctrl+C to stop sharing.");
            wait_for_shutdown_signal().await?;
            share.stop().await;
        }
        Commands::Send {
            target,
            paths,
            port,
            interface,
            pin,
            fingerprint,
            http,
            no_http_fallback,
            resume_port,
            fast_port,
            streams,
            transfer_id,
            segment_size,
            max_retries,
            workers,
            reject_symlinks,
        } => {
            if fast_port.is_some() && resume_port.is_some() {
                anyhow::bail!("cannot combine --fast-port and --resume-port in the same send");
            }
            if http && (fast_port.is_some() || resume_port.is_some()) {
                anyhow::bail!(
                    "--http cannot be combined with --fast-port or --resume-port (sidecars require mTLS)"
                );
            }
            if http && fingerprint.is_some() {
                anyhow::bail!(
                    "--http cannot be combined with --fingerprint (TLS pinning requires HTTPS)"
                );
            }
            if let Some(fp) = &fingerprint
                && !is_valid_hex_fingerprint(fp)
            {
                anyhow::bail!(
                    "invalid --fingerprint '{fp}': must be at least 8 ASCII hex digits"
                );
            }
            validate_cli_send_paths(&paths, fast_port, resume_port)?;

            let id = DeviceIdentity::load_or_create(&resolve_config_dir()?, false)?;
            let mut store = PeerStore::load(&resolve_data_dir()?)?;

            let (ip, dest_port, proto, expected_fp) = if let Some(peer) = store.resolve(&target) {
                (
                    peer.ip.clone(),
                    peer.port,
                    if http {
                        ProtocolType::Http
                    } else {
                        peer.protocol
                    },
                    if http {
                        None
                    } else {
                        fingerprint.or_else(|| peer.fingerprint.clone())
                    },
                )
            } else {
                let (ip, dest_port) = parse_peer_addr(&target, port)?;
                (
                    ip,
                    dest_port,
                    if http {
                        ProtocolType::Http
                    } else {
                        ProtocolType::Https
                    },
                    fingerprint,
                )
            };

            if let Some(fport) = fast_port {
                let addr = format!("{}:{fport}", sff_core::protocol::format_url_host(&ip));
                let fast_start = Instant::now();
                if paths.len() == 1 && paths[0].is_file() && transfer_id.is_none() {
                    let (bytes, used) = send_file_parallel(
                        &id,
                        &addr,
                        expected_fp.as_deref(),
                        pin.as_deref(),
                        &paths[0],
                        streams,
                    )
                    .await?;
                    let e2e_bps = bytes as f64 / fast_start.elapsed().as_secs_f64().max(1e-9);
                    println!(
                        "Sent {} ({}) via mTLS sff-v1 ({used} stream(s)) to {addr} — end-to-end: {}",
                        paths[0].display(),
                        format_bytes_mb(bytes),
                        format_speed_mbps(e2e_bps)
                    );
                } else {
                    let cancel = sff_core::dir_transfer::CancellationToken::new();
                    let cancel_sig = cancel.clone();
                    let sig_task = tokio::spawn(async move {
                        if wait_for_shutdown_signal().await.is_ok() {
                            cancel_sig.cancel();
                        }
                    });
                    let throttle = Arc::new(StdMutex::new(CliProgressThrottle::new(
                        Duration::from_millis(100),
                    )));
                    let throttle_cb = throttle.clone();
                    let iface_clone = interface.clone();
                    let outcome = send_directory_resumable(
                        &id,
                        &addr,
                        expected_fp.as_deref(),
                        &paths,
                        DirTransferOptions {
                            transfer_id,
                            state_dir: Some(resolve_data_dir()?),
                            pin,
                            interface: interface.clone(),
                            segment_max_entries: segment_size.max(1),
                            symlink_policy: if reject_symlinks {
                                SymlinkPolicy::Reject
                            } else {
                                SymlinkPolicy::Skip
                            },
                            retry_policy: RetryPolicy {
                                max_retries_per_file: max_retries,
                                ..RetryPolicy::default()
                            },
                            max_workers: workers
                                .unwrap_or_else(|| DirTransferOptions::default().max_workers),
                            cancel,
                            cancel_deletes_partials: false,
                            ..DirTransferOptions::default()
                        },
                        move |p| {
                            let final_tick = p.current_file.is_empty();
                            let done_flag = if final_tick { p.bytes_total_known } else { p.bytes_done };
                            let total_flag = p.bytes_total_known.max(1);
                            if !final_tick
                                && !throttle_cb.lock().unwrap().should_emit_at(
                                    done_flag.min(total_flag.saturating_sub(1)),
                                    total_flag,
                                    Instant::now(),
                                )
                            {
                                return;
                            }
                            let if_txt = iface_clone
                                .as_deref()
                                .map(|i| format!(" · {i}"))
                                .unwrap_or_default();
                            eprint!(
                                "\rseg:{} · files:{} (+{} skipped) · {} · {} (avg {}) · {}w · retries:{}{}   ",
                                p.segment_index,
                                p.files_sent,
                                p.files_skipped,
                                format_bytes_mb(p.bytes_done),
                                format_speed_mbps(p.instant_bps),
                                format_speed_mbps(p.average_bps),
                                p.active_workers,
                                p.retries,
                                if_txt
                            );
                            let _ = io::stderr().flush();
                        },
                    )
                    .await;
                    sig_task.abort();
                    eprintln!();
                    let outcome = outcome?;
                    let resume_note = if outcome.bytes_resumed > 0 {
                        format!(", resumed {}", format_bytes_mb(outcome.bytes_resumed))
                    } else {
                        String::new()
                    };
                    let skip_note = if outcome.files_skipped > 0 {
                        format!(", {} skipped", outcome.files_skipped)
                    } else {
                        String::new()
                    };
                    println!(
                        "Sent {} file(s) ({}, {} dir(s), {} segment(s), {}w peak, {} batch(es){skip_note}{resume_note}) via mTLS sff-v1 dir-engine [{}] to {addr} — upload: {}, end-to-end: {}",
                        outcome.files_sent,
                        format_bytes_mb(outcome.bytes_transferred),
                        outcome.directories_created,
                        outcome.segments_sent,
                        outcome.peak_workers,
                        outcome.batches_sent,
                        outcome.transfer_id,
                        format_speed_mbps(outcome.upload_bps),
                        format_speed_mbps(outcome.end_to_end_bps),
                    );
                }
                return Ok(());
            }

            if let Some(rport) = resume_port {
                let addr = format!("{}:{rport}", sff_core::protocol::format_url_host(&ip));
                for path in &paths {
                    let iface_clone = interface.clone();
                    let throttle = Arc::new(StdMutex::new(CliProgressThrottle::new(
                        Duration::from_millis(100),
                    )));
                    let throttle_cb = throttle.clone();
                    let res = send_file_resumable(
                        &id,
                        &addr,
                        expected_fp.as_deref(),
                        pin.as_deref(),
                        path,
                        iface_clone.clone(),
                        None,
                        move |done, total, cur_bps, avg_bps, eta| {
                            if !throttle_cb
                                .lock()
                                .unwrap()
                                .should_emit_at(done, total, Instant::now())
                            {
                                return;
                            }
                            let pct = if total > 0 {
                                (done as f64 / total as f64) * 100.0
                            } else {
                                100.0
                            };
                            let if_txt = iface_clone
                                .as_deref()
                                .map(|i| format!(" · {i}"))
                                .unwrap_or_default();
                            eprint!(
                                "\r{pct:5.1}% · {}/{} · {} (avg {}) · ETA {}{if_txt}   ",
                                format_bytes_mb(done),
                                format_bytes_mb(total),
                                format_speed_mbps(cur_bps),
                                format_speed_mbps(avg_bps),
                                format_eta(eta)
                            );
                            let _ = io::stderr().flush();
                        },
                    )
                    .await?;
                    eprintln!();
                    if res.skipped_identical {
                        println!("Skipped identical file: {}", path.display());
                    } else {
                        println!(
                            "Sent {} over mTLS (resumed from {}, {} sent — upload: {}, end-to-end: {})",
                            path.display(),
                            format_bytes_mb(res.resumed_from),
                            format_bytes_mb(res.bytes_sent_this_attempt),
                            format_speed_mbps(res.average_bps),
                            format_speed_mbps(res.end_to_end_bps)
                        );
                    }
                }
                return Ok(());
            }

            let iface_label = interface.clone();
            let v2_throttle = Arc::new(StdMutex::new(CliProgressThrottle::new(
                Duration::from_millis(100),
            )));
            let v2_throttle_cb = v2_throttle.clone();
            let outcome = send_files_v2(
                &id,
                SendOptions {
                    ip: ip.clone(),
                    port: dest_port,
                    protocol: proto,
                    http_fallback: !no_http_fallback && expected_fp.is_none(),
                    expected_fingerprint: expected_fp,
                    pin,
                    local_port: DEFAULT_PORT,
                    interface,
                },
                &paths,
                move |done, total, bps, eta| {
                    if !v2_throttle_cb
                        .lock()
                        .unwrap()
                        .should_emit_at(done, total, Instant::now())
                    {
                        return;
                    }
                    let pct = if total > 0 {
                        (done as f64 / total as f64) * 100.0
                    } else {
                        100.0
                    };
                    let if_txt = iface_label
                        .as_deref()
                        .map(|i| format!(" · {i}"))
                        .unwrap_or_default();
                    eprint!(
                        "\r{pct:5.1}% · {}/{} · {} · ETA {}{if_txt}   ",
                        format_bytes_mb(done),
                        format_bytes_mb(total),
                        format_speed_mbps(bps),
                        format_eta(eta)
                    );
                    let _ = io::stderr().flush();
                },
            )
            .await?;
            eprintln!();
            if outcome.protocol_used == ProtocolType::Http {
                eprintln!(
                    "Warning: transfer used unencrypted HTTP without TLS fingerprint pinning."
                );
            }
            if outcome.files_sent == 0 {
                if outcome.skipped_files > 0 {
                    println!(
                        "Skipped {} identical file(s) (0 bytes sent).",
                        outcome.skipped_files
                    );
                } else {
                    println!("No files sent (declined or empty).");
                }
            } else {
                let skip_note = if outcome.skipped_files > 0 {
                    format!(" ({} skipped identical)", outcome.skipped_files)
                } else {
                    String::new()
                };
                println!(
                    "Sent {} file(s) ({}) via {} to {}:{} — upload: {}, end-to-end: {}{skip_note}",
                    outcome.files_sent,
                    format_bytes_mb(outcome.total_bytes),
                    outcome.protocol_used.as_str(),
                    ip,
                    dest_port,
                    format_speed_mbps(outcome.average_bps),
                    format_speed_mbps(outcome.end_to_end_bps)
                );
            }
            if let Some(fp) = outcome.peer_fingerprint {
                println!("Peer SHA-256: {fp}");
                let verified = outcome.protocol_used == ProtocolType::Https;
                let existing_alias = store
                    .resolve(&fp)
                    .or_else(|| store.resolve(&target))
                    .map(|p| p.alias.clone())
                    .unwrap_or_else(|| ip.clone());
                store.upsert_with_verification(
                    sff_core::peers::PeerRecord {
                        alias: existing_alias,
                        fingerprint: Some(fp),
                        ip,
                        port: dest_port,
                        protocol: outcome.protocol_used,
                        device_model: None,
                        pinned: false,
                        trusted: false,
                        auto_accept: false,
                        save_dir: None,
                        last_seen_unix: sff_core::peers::now_unix(),
                    },
                    verified,
                );
                let _ = store.save();
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sff_core::peers::PeerRecord;

    #[test]
    fn truncate_chars_is_utf8_safe() {
        assert_eq!(truncate_chars("ééééééééééééé", 12), "éééééééééééé");
        assert_eq!(truncate_chars("αβγδεζηθικλμνξοπρ", 16), "αβγδεζηθικλμνξοπ");
    }

    #[test]
    fn resolve_text_target_preserves_explicit_port_and_scoped_ipv6() {
        let mut store = PeerStore::default();
        store.upsert(PeerRecord {
            alias: "Box".into(),
            fingerprint: Some("0123456789ABCDEF".into()),
            ip: "192.168.0.50".into(),
            port: 53317,
            protocol: ProtocolType::Https,
            device_model: None,
            pinned: true,
            trusted: true,
            auto_accept: true,
            save_dir: None,
            last_seen_unix: 0,
        });

        let (ip, port, fp) =
            resolve_text_target("192.168.0.50:54319", None, None, &store).unwrap();
        assert_eq!(ip, "192.168.0.50");
        assert_eq!(port, 54319);
        assert_eq!(fp.as_deref(), Some("0123456789ABCDEF"));

        // Explicit --fast-port overrides target port.
        let (_, port2, _) =
            resolve_text_target("192.168.0.50:54319", Some(55555), None, &store).unwrap();
        assert_eq!(port2, 55555);

        // Scoped IPv6 preserves explicit port.
        let (ip6, port6, _) =
            resolve_text_target("[fe80::1%eth0]:54321", None, None, &store).unwrap();
        assert_eq!(ip6, "fe80::1%eth0");
        assert_eq!(port6, 54321);

        // Non-hex fingerprint rejected.
        assert!(resolve_text_target("Box", None, Some("éééééééé".into()), &store).is_err());
    }

    #[test]
    fn desktop_and_service_renderers_write_full_escaped_paths() {
        let bin = PathBuf::from("/home/user with space/.local/bin/sff-gui");
        let cli = PathBuf::from("/home/user with space/.local/bin/sff");
        let desktop = render_main_desktop_file(&bin);
        assert!(desktop.contains("Exec=\"/home/user with space/.local/bin/sff-gui\" %U"));
        let dolphin = render_dolphin_desktop_file(&bin);
        assert!(dolphin.contains("Exec=\"/home/user with space/.local/bin/sff-gui\" %F"));
        let service = render_service_file(&cli);
        assert!(service.contains("ExecStart=\"/home/user with space/.local/bin/sff\" serve"));

        let simple_bin = PathBuf::from("/home/alice/.local/bin/sff-gui");
        assert!(
            render_main_desktop_file(&simple_bin)
                .contains("Exec=/home/alice/.local/bin/sff-gui %U")
        );
        assert!(
            render_dolphin_desktop_file(&simple_bin)
                .contains("Exec=/home/alice/.local/bin/sff-gui %F")
        );

        // Literal '%' in desktop executable paths must be escaped as '%%' per XDG spec.
        let pct_bin = PathBuf::from("/opt/100%fast/bin/sff-gui");
        assert!(render_main_desktop_file(&pct_bin).contains("Exec=/opt/100%%fast/bin/sff-gui %U"));
        let pct_space_bin = PathBuf::from("/opt/my 100% dir/bin/sff-gui");
        assert!(
            render_dolphin_desktop_file(&pct_space_bin)
                .contains("Exec=\"/opt/my 100%% dir/bin/sff-gui\" %F")
        );
    }

    #[test]
    fn cli_progress_throttle_enforces_100ms_and_guarantees_final_update() {
        let mut throttle = CliProgressThrottle::new(Duration::from_millis(100));
        let t0 = Instant::now();
        // First update always emits.
        assert!(throttle.should_emit_at(100, 1000, t0));
        // Intermediate update at 50ms is throttled.
        assert!(!throttle.should_emit_at(200, 1000, t0 + Duration::from_millis(50)));
        // Update at 100ms emits.
        assert!(throttle.should_emit_at(300, 1000, t0 + Duration::from_millis(100)));
        // Final update (done == total) ALWAYS emits even 1ms after previous update.
        assert!(throttle.should_emit_at(1000, 1000, t0 + Duration::from_millis(101)));
    }

    #[test]
    fn validate_cli_send_paths_provides_actionable_folder_guidance() {
        let dir = std::env::temp_dir().join(format!(
            "sff-cli-dir-{}-{}",
            std::process::id(),
            sff_core::peers::now_unix()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("sample.txt");
        std::fs::write(&file, b"hello").unwrap();

        // Single file succeeds in all modes.
        assert!(validate_cli_send_paths(std::slice::from_ref(&file), None, None).is_ok());

        // Directory in standard Protocol v2 gives actionable guidance mentioning --fast-port.
        let v2_err = validate_cli_send_paths(std::slice::from_ref(&dir), None, None)
            .unwrap_err()
            .to_string();
        assert!(v2_err.contains("is a directory"));
        assert!(v2_err.contains("--fast-port"));

        // Directory in --resume-port gives actionable guidance.
        let res_err = validate_cli_send_paths(std::slice::from_ref(&dir), None, Some(53318))
            .unwrap_err()
            .to_string();
        assert!(res_err.contains("--resume-port"));

        // Directory in --fast-port is allowed (batched recursive transfer).
        assert!(validate_cli_send_paths(std::slice::from_ref(&dir), Some(53319), None).is_ok());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
