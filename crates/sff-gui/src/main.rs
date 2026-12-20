use gtk4::prelude::*;
use libadwaita as adw;
use libadwaita::prelude::*;
use sff_core::identity::{APP_ID, FULL_NAME, SHORT_NAME};
use sff_core::net_diag::{FirewallStatus, collect_diagnostics};

fn build_placeholder_page(icon_name: &str, title: &str, description: &str) -> adw::StatusPage {
    adw::StatusPage::builder()
        .icon_name(icon_name)
        .title(title)
        .description(description)
        .vexpand(true)
        .build()
}

fn build_network_page() -> adw::PreferencesPage {
    let page = adw::PreferencesPage::new();
    let report = collect_diagnostics();

    let ifaces_group = adw::PreferencesGroup::builder()
        .title("LAN Interfaces")
        .description(format!(
            "Default discovery and transfer port: TCP/UDP {}",
            report.port
        ))
        .build();

    if report.lan_interfaces.is_empty() {
        let row = adw::ActionRow::builder()
            .title("No active LAN interfaces detected")
            .subtitle("Check Wi-Fi/Ethernet connectivity")
            .build();
        ifaces_group.add(&row);
    } else {
        for iface in &report.lan_interfaces {
            let v4 = if iface.ipv4.is_empty() {
                "none".to_string()
            } else {
                iface.ipv4.join(", ")
            };
            let subtitle = format!("IPv4: {v4} · IPv6 addresses: {}", iface.ipv6.len());
            let row = adw::ActionRow::builder()
                .title(&iface.name)
                .subtitle(&subtitle)
                .build();
            ifaces_group.add(&row);
        }
    }

    if !report.ignored_interfaces.is_empty() {
        let names: Vec<_> = report
            .ignored_interfaces
            .iter()
            .map(|i| i.name.as_str())
            .collect();
        let row = adw::ActionRow::builder()
            .title("Filtered virtual bridges")
            .subtitle(names.join(", "))
            .build();
        ifaces_group.add(&row);
    }

    let fw_group = adw::PreferencesGroup::builder().title("Firewall").build();
    let (fw_title, fw_subtitle) = match &report.firewall {
        FirewallStatus::Firewalld {
            tcp_open,
            udp_open,
            fix_command,
            ..
        } => {
            if tcp_open == &Some(true) && udp_open == &Some(true) {
                (
                    "firewalld active — port open".to_string(),
                    format!("TCP/UDP {} allowed", report.port),
                )
            } else {
                (
                    "firewalld active — check port".to_string(),
                    format!("Run: {fix_command}"),
                )
            }
        }
        FirewallStatus::Ufw { fix_command, .. } => (
            "ufw active — check port".to_string(),
            format!("Run: {fix_command}"),
        ),
        FirewallStatus::Nftables { fix_command, .. } => {
            ("nftables active".to_string(), fix_command.clone())
        }
        FirewallStatus::NoneDetected => (
            "No active firewall detected".to_string(),
            "Local LAN transfers should not be blocked by a host firewall".to_string(),
        ),
    };
    let fw_row = adw::ActionRow::builder()
        .title(&fw_title)
        .subtitle(&fw_subtitle)
        .subtitle_selectable(true)
        .build();
    fw_group.add(&fw_row);

    page.add(&ifaces_group);
    page.add(&fw_group);
    page
}

fn build_ui(app: &adw::Application) {
    let stack = adw::ViewStack::new();

    let send_page = build_placeholder_page(
        "document-send-symbolic",
        "Send Files",
        "Drop files or folders here — Protocol v2.2 and sff-v1 peer discovery is wired next.",
    );
    stack.add_titled_with_icon(&send_page, Some("send"), "Send", "document-send-symbolic");

    let receive_page = build_placeholder_page(
        "folder-download-symbolic",
        "Ready to Receive",
        "Listening engine, .part staging, BLAKE3 verification, and trusted auto-accept connect next.",
    );
    stack.add_titled_with_icon(
        &receive_page,
        Some("receive"),
        "Receive",
        "folder-download-symbolic",
    );

    let history_page = build_placeholder_page(
        "document-open-recent-symbolic",
        "Transfer History",
        "No transfers yet. Completed speeds, hashes, and quick re-send actions appear here.",
    );
    stack.add_titled_with_icon(
        &history_page,
        Some("history"),
        "History",
        "document-open-recent-symbolic",
    );

    let network_page = build_network_page();
    stack.add_titled_with_icon(
        &network_page,
        Some("network"),
        "Network",
        "network-workgroup-symbolic",
    );

    let switcher_title = adw::ViewSwitcher::builder()
        .stack(&stack)
        .policy(adw::ViewSwitcherPolicy::Wide)
        .build();

    let header = adw::HeaderBar::new();
    header.set_title_widget(Some(&switcher_title));

    let toolbar = adw::ToolbarView::new();
    toolbar.add_top_bar(&header);
    toolbar.set_content(Some(&stack));

    let window = adw::ApplicationWindow::builder()
        .application(app)
        .title(format!("{SHORT_NAME} — {FULL_NAME}"))
        .default_width(860)
        .default_height(600)
        .content(&toolbar)
        .build();

    window.present();
}

fn main() -> gtk4::glib::ExitCode {
    let app = adw::Application::builder()
        .application_id(APP_ID)
        .build();
    app.connect_activate(build_ui);
    app.run()
}
