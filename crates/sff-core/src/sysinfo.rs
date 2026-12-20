use crate::env_detect::{
    DesktopEnv, DistroInfo, InstallKind, detect_desktop_env, detect_distro, detect_file_managers,
    detect_install_kind, detect_session_type,
};
use crate::net_diag::{DiagnosticsReport, FirewallStatus, NetInterfaceInfo, collect_diagnostics};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemInfo {
    pub sff_version: String,
    pub arch: String,
    pub install_kind: InstallKind,
    pub distro: DistroInfo,
    pub kernel: String,
    pub desktop_env: DesktopEnv,
    pub session_type: String,
    pub file_managers: Vec<String>,
    pub cpu_model: String,
    pub cpu_threads: usize,
    pub memory_total_mib: u64,
    pub gui_runtime: Option<String>,
    pub diagnostics: DiagnosticsReport,
}

fn read_kernel_release() -> String {
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string())
}

fn read_cpu_info() -> (String, usize) {
    let raw = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let mut model = String::new();
    let mut threads = 0usize;
    for line in raw.lines() {
        if line.starts_with("processor") {
            threads += 1;
        } else if model.is_empty()
            && let Some((_, val)) = line.split_once(':')
            && (line.starts_with("model name") || line.starts_with("Hardware"))
        {
            model = val.trim().to_string();
        }
    }
    if model.is_empty() {
        model = std::env::consts::ARCH.to_string();
    }
    if threads == 0 {
        threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
    }
    (model, threads)
}

fn read_memory_total_mib() -> u64 {
    let raw = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:")
            && let Some(kib_str) = rest.split_whitespace().next()
            && let Ok(kib) = kib_str.parse::<u64>()
        {
            return kib / 1024;
        }
    }
    0
}

fn redact_diagnostics(diag: &DiagnosticsReport) -> DiagnosticsReport {
    let redact_iface = |iface: &NetInterfaceInfo| NetInterfaceInfo {
        name: iface.name.clone(),
        ipv4: iface.ipv4.iter().map(|_| "<ip>".to_string()).collect(),
        ipv6: iface.ipv6.iter().map(|_| "<ip>".to_string()).collect(),
        is_virtual_bridge: iface.is_virtual_bridge,
    };
    DiagnosticsReport {
        port: diag.port,
        lan_interfaces: diag.lan_interfaces.iter().map(redact_iface).collect(),
        ignored_interfaces: diag.ignored_interfaces.iter().map(redact_iface).collect(),
        firewall: match &diag.firewall {
            FirewallStatus::Firewalld {
                active,
                tcp_open,
                udp_open,
                fix_command,
            } => FirewallStatus::Firewalld {
                active: *active,
                tcp_open: *tcp_open,
                udp_open: *udp_open,
                fix_command: fix_command.clone(),
            },
            FirewallStatus::Ufw {
                active,
                tcp_open,
                udp_open,
                rules_verified,
                status_note,
                fix_command,
            } => FirewallStatus::Ufw {
                active: *active,
                tcp_open: *tcp_open,
                udp_open: *udp_open,
                rules_verified: *rules_verified,
                status_note: status_note.clone(),
                fix_command: fix_command.clone(),
            },
            FirewallStatus::Nftables {
                active,
                fix_command,
            } => FirewallStatus::Nftables {
                active: *active,
                fix_command: fix_command.clone(),
            },
            FirewallStatus::NoneDetected => FirewallStatus::NoneDetected,
        },
    }
}

/// Collect system, desktop, install, and network diagnostic info.
pub fn collect_system_info(gui_runtime: Option<String>, redact_network: bool) -> SystemInfo {
    let (cpu_model, cpu_threads) = read_cpu_info();
    let diag = collect_diagnostics();
    let diagnostics = if redact_network {
        redact_diagnostics(&diag)
    } else {
        diag
    };

    SystemInfo {
        sff_version: env!("CARGO_PKG_VERSION").to_string(),
        arch: std::env::consts::ARCH.to_string(),
        install_kind: detect_install_kind(),
        distro: detect_distro(),
        kernel: read_kernel_release(),
        desktop_env: detect_desktop_env(),
        session_type: detect_session_type(),
        file_managers: detect_file_managers(),
        cpu_model,
        cpu_threads,
        memory_total_mib: read_memory_total_mib(),
        gui_runtime,
        diagnostics,
    }
}

impl SystemInfo {
    pub fn firewall_summary(&self) -> String {
        match &self.diagnostics.firewall {
            FirewallStatus::Firewalld {
                active,
                tcp_open,
                udp_open,
                ..
            } => format!(
                "firewalld (active={active}, tcp_open={tcp_open:?}, udp_open={udp_open:?})"
            ),
            FirewallStatus::Ufw {
                active,
                tcp_open,
                udp_open,
                rules_verified,
                ..
            } => format!(
                "ufw (active={active}, rules_verified={rules_verified}, tcp_open={tcp_open:?}, udp_open={udp_open:?})"
            ),
            FirewallStatus::Nftables { active, .. } => format!("nftables (active={active})"),
            FirewallStatus::NoneDetected => "none detected".to_string(),
        }
    }

    pub fn summary_text(&self) -> String {
        let fms = if self.file_managers.is_empty() {
            "none detected".to_string()
        } else {
            self.file_managers.join(", ")
        };
        let mut out = format!(
            "SFF {} ({}, {})\nOS: {} (kernel {}{})\nDesktop: {} ({})\nFile managers: {}\nCPU: {} ({} threads)\nMemory: {} MiB\nFirewall: {}\nLAN interfaces: {}",
            self.sff_version,
            self.arch,
            self.install_kind.as_str(),
            self.distro.pretty_name,
            self.kernel,
            if self.distro.is_immutable { ", immutable" } else { "" },
            self.desktop_env.as_str(),
            self.session_type,
            fms,
            self.cpu_model,
            self.cpu_threads,
            self.memory_total_mib,
            self.firewall_summary(),
            self.diagnostics.lan_interfaces.len(),
        );
        if let Some(gui) = &self.gui_runtime {
            out.push_str(&format!("\nGUI runtime: {gui}"));
        }
        out
    }
}
