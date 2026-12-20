use crate::logging::sanitize_log_line;
use crate::sysinfo::SystemInfo;
use crate::updater::{REPO_NAME, REPO_OWNER};

/// Build a redacted Markdown bug report ready for preview, copy, or manual GitHub submission.
pub fn generate_bug_report(sys: &SystemInfo, recent_logs: &[String], redact_network: bool) -> String {
    let fms = if sys.file_managers.is_empty() {
        "none detected".to_string()
    } else {
        sys.file_managers.join(", ")
    };

    let mut md = String::new();
    md.push_str("## SFF Bug Report\n\n");
    md.push_str("> **Privacy notice:** This report excludes user files, file names, file contents, clipboard text, PINs, and home paths.");
    if redact_network {
        md.push_str(" LAN IP addresses and peer aliases are also redacted.");
    }
    md.push_str("\n\n");

    md.push_str("### What happened?\n_Describe the issue and steps to reproduce._\n\n");
    md.push_str("### System Information\n");
    md.push_str("| Field | Value |\n| :--- | :--- |\n");
    md.push_str(&format!("| SFF Version | `{}` (`{}`) |\n", sys.sff_version, sys.arch));
    md.push_str(&format!("| Install Kind | {} |\n", sys.install_kind.as_str()));
    md.push_str(&format!(
        "| OS | {} (`{}`{}) |\n",
        sys.distro.pretty_name,
        sys.kernel,
        if sys.distro.is_immutable { ", immutable" } else { "" }
    ));
    md.push_str(&format!("| Desktop / Session | {} (`{}`) |\n", sys.desktop_env.as_str(), sys.session_type));
    md.push_str(&format!("| File Managers | {} |\n", fms));
    md.push_str(&format!("| CPU | {} ({} threads) |\n", sys.cpu_model, sys.cpu_threads));
    md.push_str(&format!("| Memory | {} MiB |\n", sys.memory_total_mib));
    if let Some(gui) = &sys.gui_runtime {
        md.push_str(&format!("| GUI Runtime | {} |\n", gui));
    }
    md.push_str(&format!("| Firewall | {} |\n", sys.firewall_summary()));
    md.push_str(&format!("| Active LAN Interfaces | {} |\n", sys.diagnostics.lan_interfaces.len()));

    md.push_str("\n### Recent Warnings & Errors\n");
    if recent_logs.is_empty() {
        md.push_str("_No recent warnings or errors recorded._\n");
    } else {
        md.push_str("```text\n");
        for line in recent_logs {
            md.push_str(&sanitize_log_line(line, redact_network));
            md.push('\n');
        }
        md.push_str("```\n");
    }

    md
}

/// URL to open a blank GitHub issue (user pastes the reviewed Markdown report manually).
pub fn new_issue_url(title: &str) -> String {
    let encoded: String = title
        .bytes()
        .flat_map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' => vec![b as char],
            b' ' => vec!['+'],
            other => format!("%{other:02X}").chars().collect(),
        })
        .collect();
    format!("https://github.com/{REPO_OWNER}/{REPO_NAME}/issues/new?title={encoded}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sysinfo::collect_system_info;

    #[test]
    fn report_redacts_filenames_paths_and_ips() {
        let sys = collect_system_info(Some("GTK 4.20 / libadwaita 1.8".into()), true);
        let logs = vec![
            "[123] WARN sff_core::protocol: Upload failed \"PRIVATE_DOC.pdf\" at /home/alice/PRIVATE_DOC.pdf from 192.168.1.10:53317".to_string(),
        ];
        let report = generate_bug_report(&sys, &logs, true);
        assert!(!report.contains("PRIVATE_DOC.pdf"));
        assert!(!report.contains("/home/alice"));
        assert!(!report.contains("192.168.1.10"));
        assert!(report.contains("SFF Bug Report"));
        assert!(report.contains("GTK 4.20 / libadwaita 1.8"));
        assert!(new_issue_url("SFF Bug").starts_with("https://github.com/Jrixalo/sff/issues/new?title="));
    }
}
