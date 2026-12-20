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
        #[serde(default)]
        tcp_open: Option<bool>,
        #[serde(default)]
        udp_open: Option<bool>,
        #[serde(default)]
        rules_verified: bool,
        #[serde(default)]
        status_note: Option<String>,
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

/// Interpret `firewall-cmd --query-port` output: exit 0 + `yes` => `Some(true)`,
/// exit 1 + `no` => `Some(false)`, anything else => `None`.
pub fn parse_firewall_cmd_query(exit_code: Option<i32>, stdout: &str) -> Option<bool> {
    let trimmed = stdout.trim();
    match (exit_code, trimmed) {
        (Some(0), "yes") => Some(true),
        (Some(1), "no") => Some(false),
        _ => None,
    }
}

fn query_firewalld_port(spec: &str) -> Option<bool> {
    let out = Command::new("firewall-cmd")
        .args(["--query-port", spec])
        .output()
        .ok()?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    parse_firewall_cmd_query(out.status.code(), &stdout)
}

/// Parse `/etc/ufw/ufw.conf` for `ENABLED=yes` / `ENABLED=no`.
pub fn parse_ufw_conf(content: &str) -> Option<bool> {
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(val) = trimmed.strip_prefix("ENABLED=") {
            let clean = val.trim().trim_matches('"').trim_matches('\'');
            if clean.eq_ignore_ascii_case("yes") {
                return Some(true);
            }
            if clean.eq_ignore_ascii_case("no") {
                return Some(false);
            }
        }
    }
    None
}

/// Parse `ufw status` output into `(active, tcp_open, udp_open)`.
pub fn parse_ufw_status(stdout: &str, port: u16) -> (Option<bool>, Option<bool>, Option<bool>) {
    let mut active = None;
    let mut tcp_open = false;
    let mut udp_open = false;
    let port_str = port.to_string();
    let tcp_tok = format!("{port}/tcp");
    let udp_tok = format!("{port}/udp");

    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Status:") {
            let s = rest.trim().to_ascii_lowercase();
            if s == "active" {
                active = Some(true);
            } else if s == "inactive" {
                active = Some(false);
            }
            continue;
        }
        let upper = trimmed.to_ascii_uppercase();
        if !upper.contains("ALLOW") {
            continue;
        }
        let first_tok = trimmed.split_whitespace().next().unwrap_or("");
        if first_tok == tcp_tok {
            tcp_open = true;
        } else if first_tok == udp_tok {
            udp_open = true;
        } else if first_tok == port_str {
            tcp_open = true;
            udp_open = true;
        }
    }

    match active {
        Some(true) => (Some(true), Some(tcp_open), Some(udp_open)),
        Some(false) => (Some(false), None, None),
        None => (None, None, None),
    }
}

/// Inspect active Linux firewall tooling without requiring root privileges.
pub fn detect_firewall(port: u16) -> FirewallStatus {
    if let Some(state) = run_ok("systemctl", &["is-active", "firewalld"])
        && state == "active"
    {
        let tcp_spec = format!("{port}/tcp");
        let udp_spec = format!("{port}/udp");
        let tcp_open = query_firewalld_port(&tcp_spec);
        let udp_open = query_firewalld_port(&udp_spec);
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
        let fix_command = format!("sudo ufw allow {port}/tcp && sudo ufw allow {port}/udp");

        // 1. If permitted (e.g. root), inspect `ufw status` directly.
        if let Some(out) = run_ok("ufw", &["status"]) {
            let (status_active, tcp_open, udp_open) = parse_ufw_status(&out, port);
            if let Some(is_active) = status_active {
                let status_note = if is_active {
                    None
                } else {
                    Some("ufw systemd unit is active, but ufw rules are disabled (Status: inactive)".to_string())
                };
                return FirewallStatus::Ufw {
                    active: is_active,
                    tcp_open,
                    udp_open,
                    rules_verified: true,
                    status_note,
                    fix_command,
                };
            }
        }

        // 2. Unprivileged fallback: inspect `/etc/ufw/ufw.conf` if readable.
        let conf_enabled = std::fs::read_to_string("/etc/ufw/ufw.conf")
            .ok()
            .and_then(|c| parse_ufw_conf(&c));
        match conf_enabled {
            Some(false) => {
                return FirewallStatus::Ufw {
                    active: false,
                    tcp_open: None,
                    udp_open: None,
                    rules_verified: false,
                    status_note: Some(
                        "ufw systemd unit is active, but /etc/ufw/ufw.conf has ENABLED=no (firewall disabled)"
                            .to_string(),
                    ),
                    fix_command,
                };
            }
            Some(true) => {
                return FirewallStatus::Ufw {
                    active: true,
                    tcp_open: None,
                    udp_open: None,
                    rules_verified: false,
                    status_note: Some(
                        "ufw enabled in /etc/ufw/ufw.conf; rule state requires root (check with: sudo ufw status)"
                            .to_string(),
                    ),
                    fix_command,
                };
            }
            None => {
                return FirewallStatus::Ufw {
                    active: true,
                    tcp_open: None,
                    udp_open: None,
                    rules_verified: false,
                    status_note: Some(
                        "ufw systemd unit is active; rule status unverified without root (check with: sudo ufw status)"
                            .to_string(),
                    ),
                    fix_command,
                };
            }
        }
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

    #[test]
    fn parses_firewall_cmd_query_and_ufw_states_accurately() {
        assert_eq!(parse_firewall_cmd_query(Some(0), "yes\n"), Some(true));
        assert_eq!(parse_firewall_cmd_query(Some(1), "no\n"), Some(false));
        assert_eq!(parse_firewall_cmd_query(Some(252), ""), None);
        assert_eq!(parse_firewall_cmd_query(None, "no"), None);

        assert_eq!(parse_ufw_conf("# comment\nENABLED=no\n"), Some(false));
        assert_eq!(parse_ufw_conf("ENABLED=yes\n"), Some(true));
        assert_eq!(parse_ufw_conf("# empty"), None);

        let inactive = "Status: inactive\n";
        assert_eq!(parse_ufw_status(inactive, 53317), (Some(false), None, None));

        let active_closed = "Status: active\n\nTo Action From\n-- ------ ----\n22/tcp ALLOW Anywhere\n";
        assert_eq!(
            parse_ufw_status(active_closed, 53317),
            (Some(true), Some(false), Some(false))
        );

        let active_open =
            "Status: active\n\n53317/tcp ALLOW Anywhere\n53317/udp ALLOW Anywhere\n";
        assert_eq!(
            parse_ufw_status(active_open, 53317),
            (Some(true), Some(true), Some(true))
        );
    }
}
