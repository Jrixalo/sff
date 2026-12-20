use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use sff_core::device_cert::DeviceIdentity;
use sff_core::identity::{APP_ID, DEFAULT_PORT, FULL_NAME, SHORT_NAME, config_dir, data_dir};
use sff_core::integrity::{ConflictPolicy, hash_file_blake3};
use sff_core::localsend::model::discovery::ProtocolType;
use sff_core::net_diag::{FirewallStatus, collect_diagnostics};
use sff_core::peers::{PeerStore, parse_peer_addr};
use sff_core::protocol::{
    ReceiveServerOptions, SendOptions, discover_peers_v2, local_share_urls, send_files_v2,
    start_receive_server, start_share_server,
};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, mpsc};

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
    /// Manage pinned/remembered peers and run UDP multicast discovery.
    Peers {
        #[command(subcommand)]
        action: PeerCommands,
    },
    /// Run the dual-stack Protocol v2.2 receive daemon (`systemd --user` friendly).
    Serve {
        /// TCP/UDP discovery and transfer port.
        #[arg(long, default_value_t = DEFAULT_PORT)]
        port: u16,
        /// Optional network interface name to pin multicast discovery to (e.g. wlp194s0).
        #[arg(long)]
        interface: Option<String>,
        /// Directory for received files (defaults to ~/Downloads).
        #[arg(long)]
        save_dir: Option<PathBuf>,
        /// Optional PIN required from senders.
        #[arg(long)]
        pin: Option<String>,
        /// Use plain HTTP instead of HTTPS/mTLS.
        #[arg(long)]
        http: bool,
        /// Disable UDP multicast discovery listener.
        #[arg(long)]
        no_multicast: bool,
        /// Auto-accept incoming transfers (non-interactive daemon mode).
        #[arg(long, short = 'y')]
        yes: bool,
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
        /// Use plain HTTP instead of HTTPS (convenient for browsers without self-signed cert warnings).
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
    },
}

#[derive(Debug, Subcommand)]
enum PeerCommands {
    /// List remembered and pinned peers.
    List,
    /// Pin a peer by alias, fingerprint, or manual IP[:port].
    Pin {
        target: String,
        /// Custom display alias for this peer.
        #[arg(long)]
        alias: Option<String>,
        /// Default port if omitted from target.
        #[arg(long, default_value_t = DEFAULT_PORT)]
        port: u16,
        /// Expected SHA-256 TLS certificate fingerprint.
        #[arg(long)]
        fingerprint: Option<String>,
        /// Store as plain HTTP instead of HTTPS.
        #[arg(long)]
        http: bool,
    },
    /// Remove the pin flag from a peer.
    Unpin { target: String },
    /// Broadcast UDP multicast (224.0.0.167 / ff12::fd3a:e420) and discover LAN peers.
    Discover {
        /// Port to bind multicast and HTTP probes against.
        #[arg(long, default_value_t = DEFAULT_PORT)]
        port: u16,
        /// Optional network interface name to pin discovery to.
        #[arg(long)]
        interface: Option<String>,
        /// Seconds to listen for peers.
        #[arg(long, default_value_t = 3)]
        timeout: u64,
        /// Use plain HTTP for outbound announcement/probes.
        #[arg(long)]
        http: bool,
        /// Disable HTTP fallback when HTTPS probe is unreachable.
        #[arg(long)]
        no_http_fallback: bool,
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

fn format_rate(bps: f64) -> String {
    if bps >= 1024.0 * 1024.0 {
        format!("{:.2} MiB/s", bps / (1024.0 * 1024.0))
    } else if bps >= 1024.0 {
        format!("{:.1} KiB/s", bps / 1024.0)
    } else {
        format!("{:.0} B/s", bps)
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();

    match cli.command {
        Commands::Diag { json } => {
            let report = collect_diagnostics();
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
                return Ok(());
            }

            println!("{SHORT_NAME} ({FULL_NAME}) — {APP_ID}");
            println!("Port: {}", report.port);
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
                FirewallStatus::Ufw { fix_command, .. } => {
                    println!("  ufw active\n  Fix: {fix_command}");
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
                "{}  {} ({} bytes)",
                digest.blake3_hex,
                file.display(),
                digest.bytes
            );
        }
        Commands::Peers { action } => {
            let mut store = PeerStore::load(&resolve_data_dir()?)?;
            match action {
                PeerCommands::List => {
                    if store.peers.is_empty() {
                        println!("No peers recorded yet. Run `sff peers discover` or `sff peers pin <ip>`.");
                    } else {
                        for p in &store.peers {
                            let pin = if p.pinned { "PIN" } else { "   " };
                            let fp = p
                                .fingerprint
                                .as_deref()
                                .map(|s| &s[..s.len().min(12)])
                                .unwrap_or("-");
                            println!(
                                "[{pin}] {:20} {:>16}:{:<5} {:5} fp:{fp}",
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
                    println!("Pinned {} ({}:{}, {})", rec.alias, rec.ip, rec.port, rec.protocol.as_str());
                }
                PeerCommands::Unpin { target } => {
                    if store.unpin(&target) {
                        store.save()?;
                        println!("Unpinned '{target}'");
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
        Commands::Serve {
            port,
            interface,
            save_dir,
            pin,
            http,
            no_multicast,
            yes,
        } => {
            let id = Arc::new(DeviceIdentity::load_or_create(&resolve_config_dir()?, false)?);
            let store = Arc::new(Mutex::new(PeerStore::load(&resolve_data_dir()?)?));
            let protocol = if http {
                ProtocolType::Http
            } else {
                ProtocolType::Https
            };
            let dest_dir = save_dir.unwrap_or_else(default_save_dir);
            let (recv_tx, mut recv_rx) = mpsc::channel(32);

            let server = start_receive_server(
                id.clone(),
                ReceiveServerOptions {
                    port,
                    protocol,
                    pin_interface: interface.clone(),
                    save_dir: dest_dir.clone(),
                    pin,
                    enable_multicast: !no_multicast,
                    auto_accept: yes,
                    conflict_policy: ConflictPolicy::AutoRename,
                },
                Some(store),
                Some(recv_tx),
            )
            .await?;

            println!(
                "{SHORT_NAME} listening on port {} ({}, dual-stack IPv4/IPv6)",
                server.port,
                protocol.as_str()
            );
            println!("Alias:       {}", id.alias);
            println!("SHA-256:     {}", id.fingerprint);
            println!("Save dir:    {}", dest_dir.display());
            println!("Auto-accept: {yes} (pass --yes to accept incoming transfers)");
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
                while let Some(f) = recv_rx.recv().await {
                    println!(
                        "RECEIVED {} ({} bytes, blake3:{})",
                        f.path.display(),
                        f.bytes,
                        &f.blake3_hex[..f.blake3_hex.len().min(16)]
                    );
                }
            });

            tokio::signal::ctrl_c().await?;
            println!("\nShutting down...");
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
            tokio::signal::ctrl_c().await?;
            share.stop().await;
        }
        Commands::Send {
            target,
            paths,
            port,
            pin,
            fingerprint,
            http,
            no_http_fallback,
        } => {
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
                    fingerprint.or_else(|| peer.fingerprint.clone()),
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

            let outcome = send_files_v2(
                &id,
                SendOptions {
                    ip: ip.clone(),
                    port: dest_port,
                    protocol: proto,
                    http_fallback: !no_http_fallback,
                    expected_fingerprint: expected_fp,
                    pin,
                    local_port: DEFAULT_PORT,
                },
                &paths,
                |done, total, bps, eta| {
                    let pct = if total > 0 {
                        (done as f64 / total as f64) * 100.0
                    } else {
                        100.0
                    };
                    let eta_txt = eta
                        .map(|s| format!("{s:.1}s"))
                        .unwrap_or_else(|| "-".to_string());
                    eprint!(
                        "\r{pct:5.1}%  {done}/{total} B  {}  ETA {eta_txt}   ",
                        format_rate(bps)
                    );
                },
            )
            .await?;
            eprintln!();
            println!(
                "Sent {} file(s) ({} bytes) via {} to {}:{} at {}",
                outcome.files_sent,
                outcome.total_bytes,
                outcome.protocol_used.as_str(),
                ip,
                dest_port,
                format_rate(outcome.average_bps)
            );
            if let Some(fp) = outcome.peer_fingerprint {
                println!("Peer SHA-256: {fp}");
                store.upsert(sff_core::peers::PeerRecord {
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
                    last_seen_unix: sff_core::peers::now_unix(),
                });
                let _ = store.save();
            }
        }
    }

    Ok(())
}
