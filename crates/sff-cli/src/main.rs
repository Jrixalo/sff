use anyhow::Result;
use clap::{Parser, Subcommand};
use sff_core::identity::{APP_ID, DEFAULT_PORT, FULL_NAME, SHORT_NAME};
use sff_core::integrity::hash_file_blake3;
use sff_core::net_diag::{FirewallStatus, collect_diagnostics};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "sff",
    about = format!("{FULL_NAME} ({SHORT_NAME}) — fast serverless LAN transfers"),
    version
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Show detected LAN interfaces, filtered bridges, and firewall status.
    Diag {
        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Compute the streaming BLAKE3 digest of a file.
    Hash {
        /// Path to the file to hash.
        file: PathBuf,
    },
    /// Run the background receive daemon (used by `systemd --user`).
    Serve {
        /// TCP/UDP discovery and transfer port.
        #[arg(long, default_value_t = DEFAULT_PORT)]
        port: u16,
        /// Optional network interface name to bind to.
        #[arg(long)]
        interface: Option<String>,
        /// Directory for received files.
        #[arg(long)]
        save_dir: Option<PathBuf>,
    },
    /// Send files or directories to a peer (wiring into Protocol v2.2 / sff-v1 next).
    Send {
        /// Target peer alias, IP address, or pairing code.
        target: String,
        /// Files or directories to transfer.
        #[arg(required = true)]
        paths: Vec<PathBuf>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt::init();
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
                    println!(
                        "  firewalld active (tcp={tcp_open:?}, udp={udp_open:?})"
                    );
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
        Commands::Hash { file } => {
            let digest = hash_file_blake3(&file).await?;
            println!("{}  {} ({} bytes)", digest.blake3_hex, file.display(), digest.bytes);
        }
        Commands::Serve {
            port,
            interface,
            save_dir,
        } => {
            println!(
                "{SHORT_NAME} daemon scaffold ready (port={port}, interface={interface:?}, save_dir={save_dir:?})."
            );
            println!("Press Ctrl+C to exit. Protocol v2.2 server wiring is next.");
            tokio::signal::ctrl_c().await?;
        }
        Commands::Send { target, paths } => {
            println!(
                "{SHORT_NAME} send scaffold ready (target={target}, items={}). Protocol v2.2 / sff-v1 wiring is next.",
                paths.len()
            );
        }
    }

    Ok(())
}
