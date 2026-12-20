use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use sff_core::bug_report::{generate_bug_report, new_issue_url};
use sff_core::device_cert::DeviceIdentity;
use sff_core::env_detect::{
    DesktopEnv, detect_desktop_env, detect_distro, detect_file_managers, detect_install_kind,
};
use sff_core::fast_mode::{
    DEFAULT_FAST_PORT, DEFAULT_STREAMS, FastEvent, collect_entries, send_batch_fast,
    send_file_parallel, send_text_fast, start_fast_server,
};
use sff_core::identity::{APP_ID, DEFAULT_PORT, FULL_NAME, SHORT_NAME, cache_dir, config_dir, data_dir};
use sff_core::integrity::{ConflictPolicy, hash_file_blake3};
use sff_core::localsend::model::discovery::ProtocolType;
use sff_core::logging::{SffLogLayer, clear_logs, default_log_dir, read_recent_logs};
use sff_core::net_diag::{FirewallStatus, collect_diagnostics};
use sff_core::peers::{PeerStore, parse_peer_addr};
use sff_core::protocol::{
    ReceiveServerOptions, SendOptions, discover_peers_v2, local_share_urls, send_files_v2,
    start_receive_server, start_share_server,
};
use sff_core::resume::{
    DEFAULT_RESUME_PORT, ResumeStore, send_file_resumable, start_resume_server,
};
use sff_core::settings::Settings;
use sff_core::sidecar_tls::SidecarAuthConfig;
use sff_core::stats::{format_bytes_mb, format_eta, format_speed_mbps};
use sff_core::sysinfo::collect_system_info;
use sff_core::updater::{
    UpdateStatus, apply_cli_tarball_update, check_for_update, download_and_verify_asset,
    matching_cli_asset_name, upgrade_guidance,
};
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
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
        /// `sff-v1` port on the target peer.
        #[arg(long, default_value_t = DEFAULT_FAST_PORT)]
        fast_port: u16,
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
        /// Optional install prefix used to update Exec/ExecStart paths (defaults to ~/.local).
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
        #[arg(long, default_value_t = DEFAULT_PORT)]
        port: u16,
        #[arg(long)]
        fingerprint: Option<String>,
        #[arg(long)]
        http: bool,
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
    /// List paused/resumable `.sff.part` transfers.
    List,
    /// Remove stale entries (or delete all partial files with --delete-files).
    Clean {
        #[arg(long)]
        delete_files: bool,
    },
}

fn resolve_config_dir() -> Result<PathBuf> {
    config_dir().context("could not determine config directory")
}

fn resolve_data_dir() -> Result<PathBuf> {
    data_dir().context("could not determine data directory")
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

    let fmt_layer = tracing_subscriber::fmt::layer().with_filter(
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
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
                return Ok(());
            }

            println!("{SHORT_NAME} ({FULL_NAME}) — {APP_ID}");
            println!("Port: {} (resume default: {DEFAULT_RESUME_PORT})", report.port);
            if let Ok(cfg) = resolve_config_dir()
                && let Ok(id) = DeviceIdentity::load_or_create(&cfg, false)
            {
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
                                .map(|s| &s[..s.len().min(12)])
                                .unwrap_or("-");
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
                } => {
                    let proto = if http {
                        ProtocolType::Http
                    } else {
                        ProtocolType::Https
                    };
                    let rec = store.pin(&target, port, alias, proto, fingerprint)?;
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
            let mut store = ResumeStore::load(&resolve_data_dir()?)?;
            match action {
                ResumeCommands::List => {
                    if store.entries.is_empty() {
                        println!("No interrupted transfers saved.");
                    } else {
                        for e in &store.entries {
                            let pct = if e.total_bytes > 0 {
                                (e.bytes_received as f64 / e.total_bytes as f64) * 100.0
                            } else {
                                0.0
                            };
                            println!(
                                "{pct:5.1}%  {}/{}  {}  part:{}",
                                format_bytes_mb(e.bytes_received),
                                format_bytes_mb(e.total_bytes),
                                e.file_name,
                                e.part_path.display()
                            );
                        }
                    }
                }
                ResumeCommands::Clean { delete_files } => {
                    let removed = store.clean(delete_files);
                    store.save()?;
                    println!("Cleaned {removed} resume entr{}.", if removed == 1 { "y" } else { "ies" });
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
            let (ip, expected_fp) = if let Some(peer) = store.resolve(&target) {
                (
                    peer.ip.clone(),
                    fingerprint.or_else(|| peer.fingerprint.clone()),
                )
            } else {
                (parse_peer_addr(&target, fast_port)?.0, fingerprint)
            };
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
            let addr = format!("{}:{fast_port}", sff_core::protocol::format_url_host(&ip));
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
        Commands::InstallDesktop { all_de, prefix } => {
            let data_home = dirs::data_dir().context("could not resolve XDG data directory")?;
            let config_home = dirs::config_dir().context("could not resolve XDG config directory")?;
            let apps = data_home.join("applications");
            let icons = data_home.join("icons/hicolor/scalable/apps");
            let systemd = config_home.join("systemd/user");

            let distro = detect_distro();
            let de = detect_desktop_env();
            let fms = detect_file_managers();
            let has_nautilus = all_de || de == DesktopEnv::Gnome || fms.iter().any(|f| f == "nautilus");
            let has_dolphin = all_de || de == DesktopEnv::Kde || fms.iter().any(|f| f == "dolphin");

            for d in [&apps, &icons, &systemd] {
                std::fs::create_dir_all(d)?;
            }

            let mut desktop_content =
                include_str!("../../../packaging/io.github.jrixalo.sff.desktop").to_string();
            let icon_src = include_str!("../../../assets/sff-mark.svg");
            let mut service_content = include_str!("../../../packaging/sff.service").to_string();

            if let Some(pref) = &prefix {
                let default_prefix = dirs::home_dir().map(|h| h.join(".local"));
                if default_prefix.as_deref() != Some(pref.as_path()) {
                    let bin_dir = pref.join("bin");
                    service_content = service_content.replace(
                        "%h/.local/bin/sff",
                        &bin_dir.join("sff").display().to_string(),
                    );
                    desktop_content = desktop_content.replace(
                        "Exec=sff-gui",
                        &format!("Exec={}", bin_dir.join("sff-gui").display()),
                    );
                }
            }

            let desktop_dst = apps.join("io.github.jrixalo.sff.desktop");
            let icon_dst = icons.join("io.github.jrixalo.sff.svg");
            let service_dst = systemd.join("sff.service");
            std::fs::write(&desktop_dst, desktop_content)?;
            std::fs::write(&icon_dst, icon_src)?;
            std::fs::write(&service_dst, service_content)?;

            println!(
                "Detected: {} | Desktop: {} | File managers: {}",
                distro.pretty_name,
                de.as_str(),
                if fms.is_empty() { "none".to_string() } else { fms.join(", ") }
            );
            println!("Installed user desktop integration (no sudo):");
            println!("  {}", desktop_dst.display());
            println!("  {}", icon_dst.display());
            println!("  {}", service_dst.display());

            if has_nautilus {
                let nautilus = data_home.join("nautilus/scripts");
                std::fs::create_dir_all(&nautilus)?;
                let nautilus_dst = nautilus.join("Send with SFF");
                std::fs::write(&nautilus_dst, include_str!("../../../packaging/nautilus-send-with-sff.sh"))?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(&nautilus_dst, std::fs::Permissions::from_mode(0o755));
                }
                println!("  {}", nautilus_dst.display());
            }

            if has_dolphin {
                let dolphin = data_home.join("kio/servicemenus");
                std::fs::create_dir_all(&dolphin)?;
                let dolphin_dst = dolphin.join("sff-send.desktop");
                std::fs::write(&dolphin_dst, include_str!("../../../packaging/sff-send.desktop"))?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(&dolphin_dst, std::fs::Permissions::from_mode(0o755));
                }
                println!("  {}", dolphin_dst.display());
            }

            if de == DesktopEnv::Cosmic {
                println!("Note: COSMIC uses standard XDG .desktop launcher / Open With entries (installed above).");
            }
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
        } => {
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
                    start_resume_server(
                        rport,
                        dest_dir.clone(),
                        conflict_policy,
                        sidecar_auth.clone(),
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
                    start_fast_server(
                        fport,
                        dest_dir.clone(),
                        conflict_policy,
                        sidecar_auth,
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
                    "Resume port: {} (mTLS dual-stack offset-based resume active)",
                    rs.port
                );
            }
            if let Some(fs) = &fast_srv {
                println!(
                    "Fast port:   {} (mTLS dual-stack sff-v1 parallel/batch/text active)",
                    fs.port
                );
            }
            for url in local_share_urls(protocol, server.port, interface.as_deref()) {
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
                                "RECEIVED {} ({}, blake3:{})",
                                f.path.display(),
                                format_bytes_mb(f.bytes),
                                &f.blake3_hex[..f.blake3_hex.len().min(16)]
                            );
                        }
                        Some(f) = res_rx_rx.recv() => {
                            println!(
                                "RECEIVED [resumed from {}] {} ({}, blake3:{})",
                                format_bytes_mb(f.resumed_from),
                                f.path.display(),
                                format_bytes_mb(f.bytes),
                                &f.blake3_hex[..f.blake3_hex.len().min(16)]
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
                                        &blake3_hex[..blake3_hex.len().min(16)]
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
                if paths.len() == 1 && paths[0].is_file() {
                    let (bytes, used) = send_file_parallel(
                        &id,
                        &addr,
                        expected_fp.as_deref(),
                        pin.as_deref(),
                        &paths[0],
                        streams,
                    )
                    .await?;
                    println!(
                        "Sent {} ({}) via mTLS sff-v1 ({used} stream(s)) to {addr}",
                        paths[0].display(),
                        format_bytes_mb(bytes)
                    );
                } else {
                    let entries = collect_entries(&paths)?;
                    let (count, total) = send_batch_fast(
                        &id,
                        &addr,
                        expected_fp.as_deref(),
                        pin.as_deref(),
                        &id.alias,
                        &entries,
                    )
                    .await?;
                    println!(
                        "Sent {count} file(s) ({}) batched via mTLS sff-v1 to {addr}",
                        format_bytes_mb(total)
                    );
                }
                return Ok(());
            }

            if let Some(rport) = resume_port {
                let addr = format!("{}:{rport}", sff_core::protocol::format_url_host(&ip));
                for path in &paths {
                    let iface_clone = interface.clone();
                    let res = send_file_resumable(
                        &id,
                        &addr,
                        expected_fp.as_deref(),
                        pin.as_deref(),
                        path,
                        iface_clone.clone(),
                        None,
                        move |done, total, cur_bps, avg_bps, eta| {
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
                        },
                    )
                    .await?;
                    eprintln!();
                    if res.skipped_identical {
                        println!("Skipped identical file: {}", path.display());
                    } else {
                        println!(
                            "Sent {} over mTLS (resumed from {}, {} sent at {})",
                            path.display(),
                            format_bytes_mb(res.resumed_from),
                            format_bytes_mb(res.bytes_sent_this_attempt),
                            format_speed_mbps(res.average_bps)
                        );
                    }
                }
                return Ok(());
            }

            let iface_label = interface.clone();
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
                },
            )
            .await?;
            eprintln!();
            if outcome.protocol_used == ProtocolType::Http {
                eprintln!(
                    "Warning: transfer used unencrypted HTTP without TLS fingerprint pinning."
                );
            }
            if outcome.files_sent == 0 && outcome.total_bytes == 0 {
                println!("No files needed sending (skipped identical or declined).");
            } else {
                println!(
                    "Sent {} file(s) ({}) via {} to {}:{} at {}",
                    outcome.files_sent,
                    format_bytes_mb(outcome.total_bytes),
                    outcome.protocol_used.as_str(),
                    ip,
                    dest_port,
                    format_speed_mbps(outcome.average_bps)
                );
            }
            if let Some(fp) = outcome.peer_fingerprint {
                println!("Peer SHA-256: {fp}");
                let verified = outcome.protocol_used == ProtocolType::Https;
                store.upsert_with_verification(
                    sff_core::peers::PeerRecord {
                        alias: store
                            .resolve(&target)
                            .map(|p| p.alias.clone())
                            .unwrap_or_else(|| ip.clone()),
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
