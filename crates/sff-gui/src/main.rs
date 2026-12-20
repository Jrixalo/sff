use gtk4::gdk;
use gtk4::gdk_pixbuf::Pixbuf;
use gtk4::gio::MemoryInputStream;
use gtk4::glib;
use gtk4::prelude::*;
use libadwaita as adw;
use libadwaita::prelude::*;
use sff_core::device_cert::DeviceIdentity;
use sff_core::identity::{APP_ID, DEFAULT_PORT, FULL_NAME, SHORT_NAME, config_dir, data_dir};
use sff_core::net_diag::{FirewallStatus, collect_diagnostics};
use sff_core::peers::PeerStore;

const THEME_CSS: &str = include_str!("style.css");
const APP_MARK_SVG: &[u8] = include_bytes!("../../../assets/sff-mark.svg");

fn install_theme() {
    adw::StyleManager::default().set_color_scheme(adw::ColorScheme::ForceDark);

    let provider = gtk4::CssProvider::new();
    provider.load_from_string(THEME_CSS);
    if let Some(display) = gdk::Display::default() {
        gtk4::style_context_add_provider_for_display(
            &display,
            &provider,
            gtk4::STYLE_PROVIDER_PRIORITY_APPLICATION,
        );
    }
}

fn load_mark_widget(size: i32) -> gtk4::Image {
    let bytes = glib::Bytes::from_static(APP_MARK_SVG);
    let stream = MemoryInputStream::from_bytes(&bytes);
    match Pixbuf::from_stream_at_scale(&stream, size, size, true, gtk4::gio::Cancellable::NONE) {
        Ok(pixbuf) => {
            let texture = gdk::Texture::for_pixbuf(&pixbuf);
            let image = gtk4::Image::from_paintable(Some(&texture));
            image.set_pixel_size(size);
            image
        }
        Err(_) => {
            let image = gtk4::Image::from_icon_name("document-send-symbolic");
            image.set_pixel_size(size);
            image
        }
    }
}

fn make_pill(text: &str, red: bool) -> gtk4::Label {
    let label = gtk4::Label::new(Some(text));
    label.add_css_class(if red { "sff-pill-red" } else { "sff-pill" });
    label.set_valign(gtk4::Align::Center);
    label
}

fn centered_glass_card(content: &gtk4::Box) -> gtk4::Box {
    content.add_css_class("sff-glass-card");
    content.set_halign(gtk4::Align::Center);
    content.set_valign(gtk4::Align::Center);
    content.set_width_request(560);

    let wrapper = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
    wrapper.set_halign(gtk4::Align::Fill);
    wrapper.set_valign(gtk4::Align::Fill);
    wrapper.set_vexpand(true);
    wrapper.set_margin_top(28);
    wrapper.set_margin_bottom(28);
    wrapper.set_margin_start(28);
    wrapper.set_margin_end(28);
    wrapper.append(content);
    wrapper
}

fn build_send_page(peer_count: usize, pinned_count: usize) -> gtk4::Box {
    let card = gtk4::Box::new(gtk4::Orientation::Vertical, 20);

    let hero = gtk4::Box::new(gtk4::Orientation::Horizontal, 20);
    hero.set_halign(gtk4::Align::Center);
    hero.append(&load_mark_widget(78));

    let titles = gtk4::Box::new(gtk4::Orientation::Vertical, 4);
    titles.set_valign(gtk4::Align::Center);

    let wordmark = gtk4::Label::new(Some(SHORT_NAME));
    wordmark.add_css_class("sff-wordmark");
    wordmark.set_xalign(0.0);

    let sub_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
    let rule = gtk4::Box::new(gtk4::Orientation::Horizontal, 0);
    rule.add_css_class("sff-accent-rule");
    rule.set_valign(gtk4::Align::Center);
    let tagline = gtk4::Label::new(Some(FULL_NAME));
    tagline.add_css_class("sff-tagline");
    sub_row.append(&rule);
    sub_row.append(&tagline);

    titles.append(&wordmark);
    titles.append(&sub_row);
    hero.append(&titles);

    let body = gtk4::Label::new(Some(
        "Quiet, direct LAN transfers — drop files or folders here once M3 send controls connect.",
    ));
    body.add_css_class("sff-muted");
    body.set_wrap(true);
    body.set_justify(gtk4::Justification::Center);

    let pills = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
    pills.set_halign(gtk4::Align::Center);
    pills.append(&make_pill("protocol v2.2", true));
    pills.append(&make_pill(&format!("port {DEFAULT_PORT}"), false));
    pills.append(&make_pill(
        &format!("{peer_count} peers ({pinned_count} pinned)"),
        false,
    ));

    let hint = gtk4::Label::new(Some("CLI ready now: sff send <target> <file>  ·  sff share <file>"));
    hint.add_css_class("sff-mono");
    hint.set_selectable(true);

    card.append(&hero);
    card.append(&body);
    card.append(&pills);
    card.append(&hint);
    centered_glass_card(&card)
}

fn build_receive_page(identity: Option<&DeviceIdentity>) -> gtk4::Box {
    let card = gtk4::Box::new(gtk4::Orientation::Vertical, 16);

    let heading_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
    heading_row.set_halign(gtk4::Align::Center);
    let dot = gtk4::Box::new(gtk4::Orientation::Horizontal, 0);
    dot.add_css_class("sff-dot");
    dot.set_valign(gtk4::Align::Center);
    let heading = gtk4::Label::new(Some("Ready to Receive"));
    heading.add_css_class("title-2");
    heading_row.append(&dot);
    heading_row.append(&heading);

    let subtitle = gtk4::Label::new(Some(
        "Incoming files stage to .sff.part, verify SHA-256 and BLAKE3, then commit atomically.",
    ));
    subtitle.add_css_class("sff-editorial");
    subtitle.set_wrap(true);
    subtitle.set_justify(gtk4::Justification::Center);

    let meta = gtk4::Box::new(gtk4::Orientation::Vertical, 6);
    meta.set_halign(gtk4::Align::Center);
    if let Some(id) = identity {
        let alias = gtk4::Label::new(Some(&format!("alias: {}", id.alias)));
        alias.add_css_class("sff-mono");
        alias.set_selectable(true);
        let short_fp = if id.fingerprint.len() >= 24 {
            format!("sha-256: {}…{}", &id.fingerprint[..12], &id.fingerprint[id.fingerprint.len() - 12..])
        } else {
            format!("sha-256: {}", id.fingerprint)
        };
        let fp = gtk4::Label::new(Some(&short_fp));
        fp.add_css_class("sff-mono");
        fp.set_selectable(true);
        meta.append(&alias);
        meta.append(&fp);
    } else {
        let missing = gtk4::Label::new(Some("Run `sff id` to initialize this device's TLS certificate."));
        missing.add_css_class("sff-mono");
        meta.append(&missing);
    }

    let pills = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
    pills.set_halign(gtk4::Align::Center);
    pills.append(&make_pill("mTLS pinned", true));
    pills.append(&make_pill(".sff.part -> atomic", false));

    let cli_hint = gtk4::Label::new(Some("CLI ready now: sff serve --interface <iface> --yes"));
    cli_hint.add_css_class("sff-mono");
    cli_hint.set_selectable(true);

    card.append(&heading_row);
    card.append(&subtitle);
    card.append(&meta);
    card.append(&pills);
    card.append(&cli_hint);
    centered_glass_card(&card)
}

fn build_history_page() -> gtk4::Box {
    let card = gtk4::Box::new(gtk4::Orientation::Vertical, 12);

    let title = gtk4::Label::new(Some("Transfer History"));
    title.add_css_class("title-2");
    let sub = gtk4::Label::new(Some(
        "No transfers recorded yet. Completed speeds, BLAKE3 hashes, and quick re-send actions land in M3.",
    ));
    sub.add_css_class("sff-editorial");
    sub.set_wrap(true);
    sub.set_justify(gtk4::Justification::Center);

    card.append(&title);
    card.append(&sub);
    centered_glass_card(&card)
}

fn build_network_page(identity: Option<&DeviceIdentity>) -> adw::PreferencesPage {
    let page = adw::PreferencesPage::new();
    let report = collect_diagnostics();

    if let Some(id) = identity {
        let id_group = adw::PreferencesGroup::builder()
            .title("Device Identity")
            .description("Self-signed RSA-2048 certificate for Protocol v2.2 mTLS")
            .build();
        let alias_row = adw::ActionRow::builder()
            .title(&id.alias)
            .subtitle(&id.device_model)
            .build();
        alias_row.add_suffix(&make_pill("mTLS", true));
        let fp_row = adw::ActionRow::builder()
            .title("SHA-256 Fingerprint")
            .subtitle(&id.fingerprint)
            .selectable(true)
            .build();
        id_group.add(&alias_row);
        id_group.add(&fp_row);
        page.add(&id_group);
    }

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
            .subtitle("Check Wi-Fi or Ethernet connectivity")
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
                .selectable(true)
                .build();
            row.add_suffix(&make_pill("active", false));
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

    let fw_group = adw::PreferencesGroup::builder()
        .title("Firewall")
        .description("Non-root check for inbound LAN discovery and transfers")
        .build();
    let (fw_title, fw_subtitle, fw_pill_text, fw_pill_red) = match &report.firewall {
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
                    "open",
                    false,
                )
            } else {
                (
                    "firewalld active — check port".to_string(),
                    format!("Run: {fix_command}"),
                    "check",
                    true,
                )
            }
        }
        FirewallStatus::Ufw { fix_command, .. } => (
            "ufw active — check port".to_string(),
            format!("Run: {fix_command}"),
            "check",
            true,
        ),
        FirewallStatus::Nftables { fix_command, .. } => {
            ("nftables active".to_string(), fix_command.clone(), "check", true)
        }
        FirewallStatus::NoneDetected => (
            "No active firewall detected".to_string(),
            "Local LAN transfers should not be blocked by a host firewall".to_string(),
            "clear",
            false,
        ),
    };
    let fw_row = adw::ActionRow::builder()
        .title(&fw_title)
        .subtitle(&fw_subtitle)
        .selectable(true)
        .build();
    fw_row.add_suffix(&make_pill(fw_pill_text, fw_pill_red));
    fw_group.add(&fw_row);

    page.add(&ifaces_group);
    page.add(&fw_group);
    page
}

fn build_ui(app: &adw::Application) {
    install_theme();

    let identity = config_dir()
        .and_then(|dir| DeviceIdentity::load_or_create(&dir, false).ok());
    let (peer_count, pinned_count) = data_dir()
        .and_then(|dir| PeerStore::load(&dir).ok())
        .map(|s| {
            let total = s.peers.len();
            let pinned = s.peers.iter().filter(|p| p.pinned).count();
            (total, pinned)
        })
        .unwrap_or((0, 0));

    let stack = adw::ViewStack::new();
    let send_page = build_send_page(peer_count, pinned_count);
    stack.add_titled_with_icon(&send_page, Some("send"), "Send", "document-send-symbolic");

    let receive_page = build_receive_page(identity.as_ref());
    stack.add_titled_with_icon(
        &receive_page,
        Some("receive"),
        "Receive",
        "folder-download-symbolic",
    );

    let history_page = build_history_page();
    stack.add_titled_with_icon(
        &history_page,
        Some("history"),
        "History",
        "document-open-recent-symbolic",
    );

    let network_page = build_network_page(identity.as_ref());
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
        .default_width(880)
        .default_height(620)
        .content(&toolbar)
        .build();

    window.present();
}

fn main() -> glib::ExitCode {
    let app = adw::Application::builder()
        .application_id(APP_ID)
        .build();
    app.connect_activate(build_ui);
    app.run()
}
