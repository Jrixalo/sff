use crate::identity::DEFAULT_PORT;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetInterfaceInfo {
    pub name: String,
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
    pub is_virtual_bridge: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum FirewallStatus {
    Firewalld {
        active: bool,
        tcp_open: Option<bool>,
        udp_open: Option<bool>,
        fix_command: String,
    },
    Ufw {
        active: bool,
        fix_command: String,
    },
    Nftables {
        active: bool,
        fix_command: String,
    },
    NoneDetected,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticsReport {
    pub port: u16,
    pub lan_interfaces: Vec<NetInterfaceInfo>,
    pub ignored_interfaces: Vec<NetInterfaceInfo>,
    pub firewall: FirewallStatus,
}

/// True for container, VM, or virtual bridge interfaces typically excluded from LAN discovery.
pub fn is_virtual_interface_name(name: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "docker", "podman", "br-", "veth", "virbr", "cni-", "flannel", "kube", "tun", "tap",
    ];
    PREFIXES.iter().any(|p| name.starts_with(p))
}

/// List non-loopback network interfaces grouped by name, separating LAN from virtual bridges.
pub fn discover_interfaces() -> (Vec<NetInterfaceInfo>, Vec<NetInterfaceInfo>) {
    let mut grouped: BTreeMap<String, NetInterfaceInfo> = BTreeMap::new();

    if let Ok(addrs) = if_addrs::get_if_addrs() {
        for iface in addrs {
            if iface.is_loopback() {
                continue;
            }
            let entry = grouped
                .entry(iface.name.clone())
                .or_insert_with(|| NetInterfaceInfo {
                    is_virtual_bridge: is_virtual_interface_name(&iface.name),
                    name: iface.name.clone(),
                    ipv4: Vec::new(),
                    ipv6: Vec::new(),
                });
            match iface.ip() {
                IpAddr::V4(v4) => entry.ipv4.push(v4.to_string()),
                IpAddr::V6(v6) => entry.ipv6.push(v6.to_string()),
            }
        }
    }

    let mut lan = Vec::new();
    let mut ignored = Vec::new();
    for info in grouped.into_values() {
        if info.is_virtual_bridge {
            ignored.push(info);
        } else {
            lan.push(info);
        }
    }
    (lan, ignored)
}

fn run_ok(cmd: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(cmd).args(args).output().ok()?;
    if out.status.success() {
        Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        None
    }
}

/// Inspect active Linux firewall tooling without requiring root privileges.
pub fn detect_firewall(port: u16) -> FirewallStatus {
    if let Some(state) = run_ok("systemctl", &["is-active", "firewalld"])
        && state == "active"
    {
        let tcp_spec = format!("{port}/tcp");
        let udp_spec = format!("{port}/udp");
        let tcp_open = run_ok("firewall-cmd", &["--query-port", &tcp_spec]).map(|s| s == "yes");
        let udp_open = run_ok("firewall-cmd", &["--query-port", &udp_spec]).map(|s| s == "yes");
        return FirewallStatus::Firewalld {
            active: true,
            tcp_open,
            udp_open,
            fix_command: format!(
                "sudo firewall-cmd --permanent --add-port={port}/tcp --add-port={port}/udp && sudo firewall-cmd --reload"
            ),
        };
    }

    if let Some(state) = run_ok("systemctl", &["is-active", "ufw"])
        && state == "active"
    {
        return FirewallStatus::Ufw {
            active: true,
            fix_command: format!("sudo ufw allow {port}/tcp && sudo ufw allow {port}/udp"),
        };
    }

    if let Some(state) = run_ok("systemctl", &["is-active", "nftables"])
        && state == "active"
    {
        return FirewallStatus::Nftables {
            active: true,
            fix_command: format!(
                "Allow inbound TCP/UDP port {port} in your nftables ruleset (e.g. /etc/nftables.conf)"
            ),
        };
    }

    FirewallStatus::NoneDetected
}

pub fn collect_diagnostics() -> DiagnosticsReport {
    let (lan_interfaces, ignored_interfaces) = discover_interfaces();
    DiagnosticsReport {
        port: DEFAULT_PORT,
        lan_interfaces,
        ignored_interfaces,
        firewall: detect_firewall(DEFAULT_PORT),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_container_and_vm_bridges() {
        assert!(is_virtual_interface_name("docker0"));
        assert!(is_virtual_interface_name("podman0"));
        assert!(is_virtual_interface_name("vethabc123"));
        assert!(is_virtual_interface_name("virbr0"));
        assert!(is_virtual_interface_name("br-99aabb"));
        assert!(!is_virtual_interface_name("wlp194s0"));
        assert!(!is_virtual_interface_name("enp4s0"));
    }
}
