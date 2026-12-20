mod settings_page;

use gtk4::gdk;
use gtk4::gdk_pixbuf::Pixbuf;
use gtk4::gio::{self, MemoryInputStream};
use gtk4::glib;
use gtk4::prelude::*;
use libadwaita as adw;
use libadwaita::prelude::*;
use sff_core::device_cert::DeviceIdentity;
use sff_core::env_detect::detect_install_kind;
use sff_core::fast_mode::{DEFAULT_FAST_PORT, send_text_fast};
use sff_core::history::{HistoryEntry, HistoryStore, TransferDirection};
use sff_core::identity::{APP_ID, DEFAULT_PORT, FULL_NAME, SHORT_NAME, cache_dir, config_dir, data_dir};
use sff_core::integrity::ConflictPolicy;
use sff_core::localsend::model::discovery::ProtocolType;
use sff_core::logging::{LogHandle, SffLogLayer, default_log_dir};
use sff_core::net_diag::{FirewallStatus, collect_diagnostics};
use sff_core::peers::{PeerRecord, PeerStore, now_unix, parse_peer_addr};
use sff_core::protocol::{
    IncomingTransferPrompt, ReceiveServerOptions, RunningReceiveServer, SendOptions,
    discover_peers_v2, send_files_v2, start_receive_server_with_approval,
};
use sff_core::settings::Settings;
use sff_core::stats::{format_bytes_mb, format_eta, format_speed_mbps};
use sff_core::updater::{ReleaseInfo, UpdateStatus, check_for_update, upgrade_guidance};
use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::{Arc, mpsc};
use std::time::Duration;
use tokio::sync::Mutex as TokioMutex;
use tracing_subscriber::prelude::*;

const THEME_CSS: &str = include_str!("style.css");
const APP_MARK_SVG: &[u8] = include_bytes!("../../../assets/sff-mark.svg");

type SendOutcome = (
    usize,
    u64,
    f64,
    String,
    Vec<PathBuf>,
    Option<String>,
    ProtocolType,
);

enum UiEvent {
    PeersDiscovered {
        peers: Vec<PeerRecord>,
        error: Option<String>,
    },
    SendProgress {
        done: u64,
        total: u64,
        bps: f64,
        eta: Option<f64>,
    },
    SendFinished {
        result: Result<SendOutcome, String>,
    },
    ClipboardFinished {
        result: Result<String, String>,
    },
    ServerState {
        running: bool,
        port: u16,
        protocol: ProtocolType,
        multicast: bool,
        error: Option<String>,
    },
    IncomingTransfer(IncomingTransferPrompt),
    FileReceived {
        file_name: String,
        path: PathBuf,
        bytes: u64,
        blake3_hex: String,
    },
    UpdateCheckFinished {
        manual: bool,
        result: Result<UpdateStatus, String>,
    },
}

struct SharedState {
    rt: Arc<tokio::runtime::Runtime>,
    identity: Option<Arc<DeviceIdentity>>,
    data_dir: Option<PathBuf>,
    peers: Vec<PeerRecord>,
    history: HistoryStore,
    selected_files: Vec<PathBuf>,
    pinned_interface: Option<String>,
    save_dir: PathBuf,
    conflict_policy: ConflictPolicy,
    server: Option<Arc<TokioMutex<Option<RunningReceiveServer>>>>,
    ui_tx: mpsc::Sender<UiEvent>,
    sending: bool,
    listening: bool,
}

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
    match Pixbuf::from_stream_at_scale(&stream, size, size, true, gio::Cancellable::NONE) {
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

fn copy_to_clipboard(text: &str) {
    if let Some(display) = gdk::Display::default() {
        display.clipboard().set_text(text);
    }
}

fn show_toast(overlay: &adw::ToastOverlay, message: &str) {
    let toast = adw::Toast::new(message);
    toast.set_timeout(3);
    overlay.add_toast(toast);
}

fn send_desktop_notification(app: &adw::Application, title: &str, body: &str) {
    let notif = gio::Notification::new(title);
    notif.set_body(Some(body));
    app.send_notification(None, &notif);
}

fn clear_listbox(list: &gtk4::ListBox) {
    while let Some(child) = list.first_child() {
        list.remove(&child);
    }
}

fn rebuild_peer_rows(
    list: &gtk4::ListBox,
    peers: &[PeerRecord],
    target_entry: &gtk4::Entry,
    toast_overlay: &adw::ToastOverlay,
) {
    clear_listbox(list);
    if peers.is_empty() {
        let row = adw::ActionRow::builder()
            .title("No peers discovered yet")
            .subtitle("Click Discover or enter an IP address above")
            .build();
        list.append(&row);
        return;
    }

    for peer in peers {
        let mut tags = Vec::new();
        if peer.trusted {
            tags.push("trusted");
        }
        if peer.auto_accept {
            tags.push("auto");
        }
        if peer.pinned {
            tags.push("pinned");
        }
        let subtitle = format!(
            "{}:{} · {}",
            peer.ip,
            peer.port,
            peer.protocol.as_str()
        );
        let row = adw::ActionRow::builder()
            .title(&peer.alias)
            .subtitle(&subtitle)
            .activatable(true)
            .build();
        if !tags.is_empty() {
            row.add_suffix(&make_pill(&tags.join(" "), peer.trusted));
        }
        let select_btn = gtk4::Button::with_label("Use");
        select_btn.add_css_class("sff-soft-btn");
        select_btn.set_valign(gtk4::Align::Center);
        let alias = peer.alias.clone();
        let entry = target_entry.clone();
        let overlay = toast_overlay.clone();
        select_btn.connect_clicked(move |_| {
            entry.set_text(&alias);
            show_toast(&overlay, &format!("Target set to {alias}"));
        });
        row.add_suffix(&select_btn);
        list.append(&row);
    }
}

fn rebuild_selected_files(list: &gtk4::ListBox, files: &[PathBuf]) {
    clear_listbox(list);
    if files.is_empty() {
        let row = adw::ActionRow::builder()
            .title("No files selected")
            .subtitle("Drop files onto the zone above or click Choose Files")
            .build();
        list.append(&row);
        return;
    }

    for path in files {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.display().to_string());
        let size = std::fs::metadata(path)
            .map(|m| format_bytes_mb(m.len()))
            .unwrap_or_else(|_| "unknown".to_string());
        let row = adw::ActionRow::builder()
            .title(&name)
            .subtitle(path.parent().map(|p| p.display().to_string()).unwrap_or_default())
            .build();
        row.add_suffix(&make_pill(&size, false));
        list.append(&row);
    }
}

fn rebuild_history_rows(list: &gtk4::ListBox, store: &HistoryStore, query: &str) {
    clear_listbox(list);
    let matches = store.search(query);
    if matches.is_empty() {
        let msg = if query.trim().is_empty() {
            "No transfers recorded yet"
        } else {
            "No matching transfers"
        };
        let row = adw::ActionRow::builder()
            .title(msg)
            .subtitle("Completed sends and receives appear here automatically")
            .build();
        list.append(&row);
        return;
    }

    for entry in matches {
        let is_recv = entry.direction == TransferDirection::Received;
        let short_hash = entry
            .blake3_hex
            .as_deref()
            .map(|h| format!(" · blake3:{}", &h[..h.len().min(10)]))
            .unwrap_or_default();
        let subtitle = format!(
            "{} · {} · {}{short_hash}",
            entry.peer_alias,
            format_bytes_mb(entry.bytes),
            format_speed_mbps(entry.average_bps)
        );
        let row = adw::ActionRow::builder()
            .title(&entry.file_name)
            .subtitle(&subtitle)
            .build();
        row.add_suffix(&make_pill(if is_recv { "in" } else { "out" }, is_recv));

        if let Some(parent) = entry.path.parent() {
            let open_btn = gtk4::Button::from_icon_name("folder-open-symbolic");
            open_btn.add_css_class("flat");
            open_btn.set_tooltip_text(Some("Open containing folder"));
            open_btn.set_valign(gtk4::Align::Center);
            let dir = parent.to_path_buf();
            open_btn.connect_clicked(move |_| {
                let _ = std::process::Command::new("xdg-open").arg(&dir).spawn();
            });
            row.add_suffix(&open_btn);
        }
        list.append(&row);
    }
}

fn conflict_to_index(policy: ConflictPolicy) -> u32 {
    match policy {
        ConflictPolicy::AutoRename => 0,
        ConflictPolicy::SkipIdentical => 1,
        ConflictPolicy::Overwrite => 2,
    }
}

fn conflict_from_index(idx: u32) -> ConflictPolicy {
    match idx {
        0 => ConflictPolicy::AutoRename,
        1 => ConflictPolicy::SkipIdentical,
        _ => ConflictPolicy::Overwrite,
    }
}

fn populate_network_page(
    container: &gtk4::Box,
    state: &Rc<RefCell<SharedState>>,
    toast_overlay: &adw::ToastOverlay,
) {
    while let Some(child) = container.first_child() {
        container.remove(&child);
    }

    let report = collect_diagnostics();
    let (identity_opt, current_pin) = {
        let st = state.borrow();
        (st.identity.clone(), st.pinned_interface.clone())
    };

    let page = adw::PreferencesPage::new();

    if let Some(id) = identity_opt {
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
        let copy_fp = gtk4::Button::from_icon_name("edit-copy-symbolic");
        copy_fp.add_css_class("flat");
        copy_fp.set_tooltip_text(Some("Copy fingerprint"));
        copy_fp.set_valign(gtk4::Align::Center);
        let fp_text = id.fingerprint.clone();
        let ov = toast_overlay.clone();
        copy_fp.connect_clicked(move |_| {
            copy_to_clipboard(&fp_text);
            show_toast(&ov, "Copied SHA-256 fingerprint");
        });
        fp_row.add_suffix(&copy_fp);

        id_group.add(&alias_row);
        id_group.add(&fp_row);
        page.add(&id_group);
    }

    // Interface pin selector
    let pin_group = adw::PreferencesGroup::builder()
        .title("Interface Pinning")
        .description("Used by Discover and Receive; Auto skips virtual/container bridges")
        .build();
    let mut iface_choices = vec!["Auto (filter bridges)".to_string()];
    let mut selected_idx = 0u32;
    for (i, iface) in report.lan_interfaces.iter().enumerate() {
        iface_choices.push(iface.name.clone());
        if current_pin.as_deref() == Some(iface.name.as_str()) {
            selected_idx = (i + 1) as u32;
        }
    }
    let str_refs: Vec<&str> = iface_choices.iter().map(String::as_str).collect();
    let pin_model = gtk4::StringList::new(&str_refs);
    let pin_row = adw::ComboRow::builder()
        .title("Active Interface")
        .model(&pin_model)
        .selected(selected_idx)
        .build();
    let st_pin = state.clone();
    let choices_clone = iface_choices.clone();
    let ov_pin = toast_overlay.clone();
    pin_row.connect_selected_notify(move |row| {
        let idx = row.selected() as usize;
        let pinned = if idx == 0 {
            None
        } else {
            choices_clone.get(idx).cloned()
        };
        let label = pinned
            .clone()
            .unwrap_or_else(|| "Auto (filter bridges)".to_string());
        st_pin.borrow_mut().pinned_interface = pinned;
        show_toast(&ov_pin, &format!("Interface set to {label}"));
    });
    pin_group.add(&pin_row);
    page.add(&pin_group);

    let ifaces_group = adw::PreferencesGroup::builder()
        .title("LAN Interfaces")
        .description(format!(
            "Default discovery and transfer port: TCP/UDP {}",
            report.port
        ))
        .build();
    if report.lan_interfaces.is_empty() {
        ifaces_group.add(
            &adw::ActionRow::builder()
                .title("No active LAN interfaces detected")
                .subtitle("Check Wi-Fi or Ethernet connectivity")
                .build(),
        );
    } else {
        for iface in &report.lan_interfaces {
            let v4 = if iface.ipv4.is_empty() {
                "none".to_string()
            } else {
                iface.ipv4.join(", ")
            };
            let row = adw::ActionRow::builder()
                .title(&iface.name)
                .subtitle(format!("IPv4: {v4} · IPv6 addresses: {}", iface.ipv6.len()))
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
        ifaces_group.add(
            &adw::ActionRow::builder()
                .title("Filtered virtual bridges")
                .subtitle(names.join(", "))
                .build(),
        );
    }
    page.add(&ifaces_group);

    let fw_group = adw::PreferencesGroup::builder()
        .title("Firewall")
        .description("Non-root check for inbound LAN discovery and transfers")
        .build();
    let (fw_title, fw_subtitle, fw_pill_text, fw_pill_red, copy_fix) = match &report.firewall {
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
                    None,
                )
            } else {
                (
                    "firewalld active — check port".to_string(),
                    fix_command.clone(),
                    "check",
                    true,
                    Some(fix_command.clone()),
                )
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
            if !*active {
                (
                    "ufw inactive (disabled)".to_string(),
                    status_note
                        .clone()
                        .unwrap_or_else(|| "Local LAN transfers should not be blocked".to_string()),
                    "clear",
                    false,
                    None,
                )
            } else if *tcp_open == Some(true) && *udp_open == Some(true) {
                (
                    "ufw active — port 53317 open".to_string(),
                    "TCP and UDP rules are allowed".to_string(),
                    "open",
                    false,
                    None,
                )
            } else {
                (
                    "ufw active — check port".to_string(),
                    status_note
                        .clone()
                        .unwrap_or_else(|| fix_command.clone()),
                    "check",
                    true,
                    Some(fix_command.clone()),
                )
            }
        }
        FirewallStatus::Nftables { fix_command, .. } => (
            "nftables active".to_string(),
            fix_command.clone(),
            "check",
            true,
            Some(fix_command.clone()),
        ),
        FirewallStatus::NoneDetected => (
            "No active firewall detected".to_string(),
            "Local LAN transfers should not be blocked".to_string(),
            "clear",
            false,
            None,
        ),
    };
    let fw_row = adw::ActionRow::builder()
        .title(&fw_title)
        .subtitle(&fw_subtitle)
        .selectable(true)
        .build();
    fw_row.add_suffix(&make_pill(fw_pill_text, fw_pill_red));
    if let Some(cmd) = copy_fix {
        let btn = gtk4::Button::from_icon_name("edit-copy-symbolic");
        btn.add_css_class("flat");
        btn.set_tooltip_text(Some("Copy firewall fix command"));
        btn.set_valign(gtk4::Align::Center);
        let ov = toast_overlay.clone();
        btn.connect_clicked(move |_| {
            copy_to_clipboard(&cmd);
            show_toast(&ov, "Copied firewall command");
        });
        fw_row.add_suffix(&btn);
    }
    fw_group.add(&fw_row);

    let refresh_btn = gtk4::Button::with_label("Refresh Diagnostics");
    refresh_btn.add_css_class("sff-soft-btn");
    refresh_btn.set_halign(gtk4::Align::Start);
    refresh_btn.set_margin_top(12);
    let cont_clone = container.clone();
    let st_clone = state.clone();
    let ov_clone = toast_overlay.clone();
    refresh_btn.connect_clicked(move |_| {
        populate_network_page(&cont_clone, &st_clone, &ov_clone);
        show_toast(&ov_clone, "Diagnostics refreshed");
    });

    let refresh_wrap = gtk4::Box::new(gtk4::Orientation::Horizontal, 0);
    refresh_wrap.append(&refresh_btn);
    fw_group.add(&refresh_wrap);
    page.add(&fw_group);

    container.append(&page);
}

type FileQueueCallback = Rc<RefCell<Option<Rc<dyn Fn(Vec<PathBuf>)>>>>;

fn build_ui(
    app: &adw::Application,
    initial_files: Vec<PathBuf>,
    settings: Rc<RefCell<Settings>>,
    log_handle: Option<LogHandle>,
    queue_cb_slot: &FileQueueCallback,
) {
    install_theme();

    let rt = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("failed to start tokio runtime"),
    );
    let cfg_dir = config_dir();
    let d_dir = data_dir();
    let identity = cfg_dir
        .as_ref()
        .and_then(|dir| DeviceIdentity::load_or_create(dir, false).ok())
        .map(Arc::new);
    let peers = d_dir
        .as_ref()
        .and_then(|dir| PeerStore::load(dir).ok())
        .map(|s| s.peers)
        .unwrap_or_default();
    let history = d_dir
        .as_ref()
        .and_then(|dir| HistoryStore::load(dir).ok())
        .unwrap_or_default();

    let initial_save_dir = settings.borrow().effective_save_dir();
    let initial_conflict = settings.borrow().conflict_policy;
    let initial_pin = settings.borrow().pinned_interface.clone();

    let (ui_tx, ui_rx) = mpsc::channel::<UiEvent>();
    let state = Rc::new(RefCell::new(SharedState {
        rt,
        identity,
        data_dir: d_dir,
        peers,
        history,
        selected_files: initial_files,
        pinned_interface: initial_pin,
        save_dir: initial_save_dir,
        conflict_policy: initial_conflict,
        server: Some(Arc::new(TokioMutex::new(None))),
        ui_tx,
        sending: false,
        listening: false,
    }));

    let toast_overlay = adw::ToastOverlay::new();
    let stack = adw::ViewStack::new();

    // ---------- SEND TAB ----------
    let send_scroll = gtk4::ScrolledWindow::builder()
        .hscrollbar_policy(gtk4::PolicyType::Never)
        .vexpand(true)
        .build();
    let send_root = gtk4::Box::new(gtk4::Orientation::Vertical, 18);
    send_root.set_margin_top(24);
    send_root.set_margin_bottom(24);
    send_root.set_margin_start(28);
    send_root.set_margin_end(28);
    send_root.set_halign(gtk4::Align::Fill);

    let send_card = gtk4::Box::new(gtk4::Orientation::Vertical, 16);
    send_card.add_css_class("sff-glass-card");

    let hero = gtk4::Box::new(gtk4::Orientation::Horizontal, 16);
    hero.set_halign(gtk4::Align::Center);
    hero.append(&load_mark_widget(62));
    let titles = gtk4::Box::new(gtk4::Orientation::Vertical, 2);
    titles.set_valign(gtk4::Align::Center);
    let wordmark = gtk4::Label::new(Some(SHORT_NAME));
    wordmark.add_css_class("sff-wordmark");
    wordmark.set_xalign(0.0);
    let sub_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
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
    send_card.append(&hero);

    // Drop zone + file chooser
    let drop_zone = gtk4::Box::new(gtk4::Orientation::Vertical, 10);
    drop_zone.add_css_class("sff-drop-zone");
    let drop_label = gtk4::Label::new(Some("Drop files here, or pick files to send"));
    drop_label.add_css_class("sff-editorial");
    let pick_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
    pick_row.set_halign(gtk4::Align::Center);
    let choose_btn = gtk4::Button::with_label("Choose Files");
    choose_btn.add_css_class("sff-soft-btn");
    let clear_files_btn = gtk4::Button::with_label("Clear");
    clear_files_btn.add_css_class("sff-soft-btn");
    let clip_btn = gtk4::Button::with_label("Send Clipboard");
    clip_btn.add_css_class("sff-soft-btn");
    pick_row.append(&choose_btn);
    pick_row.append(&clip_btn);
    pick_row.append(&clear_files_btn);
    drop_zone.append(&drop_label);
    drop_zone.append(&pick_row);
    send_card.append(&drop_zone);

    let files_list = gtk4::ListBox::new();
    files_list.add_css_class("boxed-list");
    files_list.set_selection_mode(gtk4::SelectionMode::None);
    rebuild_selected_files(&files_list, &state.borrow().selected_files);
    send_card.append(&files_list);

    // Target + action row
    let target_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
    let target_entry = gtk4::Entry::builder()
        .placeholder_text("Peer alias, IPv4, or [IPv6]:port")
        .hexpand(true)
        .build();
    let discover_btn = gtk4::Button::with_label("Discover");
    discover_btn.add_css_class("sff-soft-btn");
    let send_btn = gtk4::Button::with_label("Send");
    send_btn.add_css_class("suggested-action");
    target_row.append(&target_entry);
    target_row.append(&discover_btn);
    target_row.append(&send_btn);
    send_card.append(&target_row);

    // Progress bar + live MB/s ETA
    let send_progress = gtk4::ProgressBar::new();
    send_progress.set_visible(false);
    let send_stats_label = gtk4::Label::new(Some(""));
    send_stats_label.add_css_class("sff-mono");
    send_stats_label.set_xalign(0.0);
    send_stats_label.set_visible(false);
    send_card.append(&send_progress);
    send_card.append(&send_stats_label);

    send_root.append(&send_card);

    // Peers group
    let peers_heading = gtk4::Label::new(Some("Nearby & Pinned Peers"));
    peers_heading.add_css_class("heading");
    peers_heading.set_xalign(0.0);
    let peers_list = gtk4::ListBox::new();
    peers_list.add_css_class("boxed-list");
    peers_list.set_selection_mode(gtk4::SelectionMode::None);
    rebuild_peer_rows(&peers_list, &state.borrow().peers, &target_entry, &toast_overlay);
    send_root.append(&peers_heading);
    send_root.append(&peers_list);

    send_scroll.set_child(Some(&send_root));
    stack.add_titled_with_icon(&send_scroll, Some("send"), "Send", "document-send-symbolic");

    // Drag-and-drop wiring
    let drop_target = gtk4::DropTarget::new(gdk::FileList::static_type(), gdk::DragAction::COPY);
    {
        let st = state.clone();
        let fl = files_list.clone();
        let ov = toast_overlay.clone();
        drop_target.connect_drop(move |_, value, _, _| {
            if let Ok(file_list) = value.get::<gdk::FileList>() {
                let mut added = 0usize;
                let mut guard = st.borrow_mut();
                for f in file_list.files() {
                    if let Some(path) = f.path()
                        && path.is_file()
                        && !guard.selected_files.contains(&path)
                    {
                        guard.selected_files.push(path);
                        added += 1;
                    }
                }
                rebuild_selected_files(&fl, &guard.selected_files);
                if added > 0 {
                    show_toast(&ov, &format!("Added {added} file(s)"));
                }
                return true;
            }
            false
        });
    }
    drop_zone.add_controller(drop_target);

    // ---------- RECEIVE TAB ----------
    let recv_scroll = gtk4::ScrolledWindow::builder()
        .hscrollbar_policy(gtk4::PolicyType::Never)
        .vexpand(true)
        .build();
    let recv_root = gtk4::Box::new(gtk4::Orientation::Vertical, 18);
    recv_root.set_margin_top(24);
    recv_root.set_margin_bottom(24);
    recv_root.set_margin_start(28);
    recv_root.set_margin_end(28);

    let recv_card = gtk4::Box::new(gtk4::Orientation::Vertical, 14);
    recv_card.add_css_class("sff-glass-card");

    let recv_head = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
    let recv_dot = gtk4::Box::new(gtk4::Orientation::Horizontal, 0);
    recv_dot.add_css_class("sff-dot-idle");
    recv_dot.set_valign(gtk4::Align::Center);
    let recv_title = gtk4::Label::new(Some("Receive Engine"));
    recv_title.add_css_class("title-3");
    let recv_status_pill = make_pill("stopped", false);
    let toggle_btn = gtk4::Button::with_label("Start Listening");
    toggle_btn.add_css_class("suggested-action");
    let spacer = gtk4::Box::new(gtk4::Orientation::Horizontal, 0);
    spacer.set_hexpand(true);
    recv_head.append(&recv_dot);
    recv_head.append(&recv_title);
    recv_head.append(&recv_status_pill);
    recv_head.append(&spacer);
    recv_head.append(&toggle_btn);
    recv_card.append(&recv_head);

    let recv_sub = gtk4::Label::new(Some(
        "Stages uploads to .sff.part, verifies SHA-256 and BLAKE3, and commits atomically.",
    ));
    recv_sub.add_css_class("sff-editorial");
    recv_sub.set_xalign(0.0);
    recv_sub.set_wrap(true);
    recv_card.append(&recv_sub);

    let controls = gtk4::ListBox::new();
    controls.add_css_class("boxed-list");
    controls.set_selection_mode(gtk4::SelectionMode::None);

    let save_row = adw::ActionRow::builder()
        .title("Save Folder")
        .subtitle(state.borrow().save_dir.display().to_string())
        .build();
    let pick_dir_btn = gtk4::Button::with_label("Change");
    pick_dir_btn.add_css_class("sff-soft-btn");
    pick_dir_btn.set_valign(gtk4::Align::Center);
    save_row.add_suffix(&pick_dir_btn);
    controls.append(&save_row);

    let conflict_model = gtk4::StringList::new(&["Auto-rename", "Skip identical", "Overwrite"]);
    let conflict_row = adw::ComboRow::builder()
        .title("File Conflict Policy")
        .model(&conflict_model)
        .selected(conflict_to_index(settings.borrow().conflict_policy))
        .build();
    {
        let st = state.clone();
        let s = settings.clone();
        conflict_row.connect_selected_notify(move |row| {
            let pol = conflict_from_index(row.selected());
            st.borrow_mut().conflict_policy = pol;
            let mut g = s.borrow_mut();
            g.conflict_policy = pol;
            if let Some(cfg) = config_dir() {
                let _ = g.save(&cfg);
            }
        });
    }
    controls.append(&conflict_row);

    let auto_accept_row = adw::SwitchRow::builder()
        .title("Auto-accept all senders")
        .subtitle(
            "Off asks before accepting untrusted senders; trusted peers with auto-accept are always accepted over mTLS",
        )
        .active(settings.borrow().auto_accept_all)
        .build();
    {
        let s = settings.clone();
        let ov = toast_overlay.clone();
        auto_accept_row.connect_active_notify(move |row| {
            let active = row.is_active();
            let mut g = s.borrow_mut();
            g.auto_accept_all = active;
            if let Some(cfg) = config_dir() {
                let _ = g.save(&cfg);
            }
            if active {
                show_toast(
                    &ov,
                    "Warning: auto-accepting incoming files from any LAN sender",
                );
            }
        });
    }
    controls.append(&auto_accept_row);

    let http_mode_row = adw::SwitchRow::builder()
        .title("Plain HTTP mode")
        .subtitle("Off uses HTTPS/mTLS with SHA-256 pinning")
        .active(settings.borrow().plain_http)
        .build();
    {
        let s = settings.clone();
        http_mode_row.connect_active_notify(move |row| {
            let mut g = s.borrow_mut();
            g.plain_http = row.is_active();
            if let Some(cfg) = config_dir() {
                let _ = g.save(&cfg);
            }
        });
    }
    controls.append(&http_mode_row);

    recv_card.append(&controls);
    recv_root.append(&recv_card);

    let recent_heading = gtk4::Label::new(Some("Received This Session"));
    recent_heading.add_css_class("heading");
    recent_heading.set_xalign(0.0);
    let recent_list = gtk4::ListBox::new();
    recent_list.add_css_class("boxed-list");
    recent_list.set_selection_mode(gtk4::SelectionMode::None);
    recent_list.append(
        &adw::ActionRow::builder()
            .title("Waiting for incoming files")
            .subtitle("Start listening above to accept transfers")
            .build(),
    );
    recv_root.append(&recent_heading);
    recv_root.append(&recent_list);

    recv_scroll.set_child(Some(&recv_root));
    stack.add_titled_with_icon(
        &recv_scroll,
        Some("receive"),
        "Receive",
        "folder-download-symbolic",
    );

    // ---------- HISTORY TAB ----------
    let hist_scroll = gtk4::ScrolledWindow::builder()
        .hscrollbar_policy(gtk4::PolicyType::Never)
        .vexpand(true)
        .build();
    let hist_root = gtk4::Box::new(gtk4::Orientation::Vertical, 16);
    hist_root.set_margin_top(24);
    hist_root.set_margin_bottom(24);
    hist_root.set_margin_start(28);
    hist_root.set_margin_end(28);

    let hist_bar = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
    let search_entry = gtk4::SearchEntry::builder()
        .placeholder_text("Search filename, peer, or BLAKE3 hash…")
        .hexpand(true)
        .build();
    let clear_hist_btn = gtk4::Button::with_label("Clear");
    clear_hist_btn.add_css_class("sff-soft-btn");
    hist_bar.append(&search_entry);
    hist_bar.append(&clear_hist_btn);
    hist_root.append(&hist_bar);

    let hist_list = gtk4::ListBox::new();
    hist_list.add_css_class("boxed-list");
    hist_list.set_selection_mode(gtk4::SelectionMode::None);
    rebuild_history_rows(&hist_list, &state.borrow().history, "");
    hist_root.append(&hist_list);

    hist_scroll.set_child(Some(&hist_root));
    stack.add_titled_with_icon(
        &hist_scroll,
        Some("history"),
        "History",
        "document-open-recent-symbolic",
    );

    // ---------- NETWORK TAB ----------
    let net_box = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
    populate_network_page(&net_box, &state, &toast_overlay);
    stack.add_titled_with_icon(
        &net_box,
        Some("network"),
        "Network",
        "network-workgroup-symbolic",
    );

    // ---------- HEADER, UPDATE BANNER & WINDOW ----------
    let switcher_title = adw::ViewSwitcher::builder()
        .stack(&stack)
        .policy(adw::ViewSwitcherPolicy::Wide)
        .build();
    let header = adw::HeaderBar::new();
    header.set_title_widget(Some(&switcher_title));

    let update_banner = adw::Banner::new("");
    update_banner.set_button_label(Some("View / Update"));
    update_banner.set_revealed(false);

    let toolbar = adw::ToolbarView::new();
    toolbar.add_top_bar(&header);
    toolbar.add_top_bar(&update_banner);
    toolbar.set_content(Some(&stack));
    toast_overlay.set_child(Some(&toolbar));

    let window = adw::ApplicationWindow::builder()
        .application(app)
        .title(format!("{SHORT_NAME} — {FULL_NAME}"))
        .default_width(940)
        .default_height(680)
        .content(&toast_overlay)
        .build();

    let latest_release_slot: Rc<RefCell<Option<ReleaseInfo>>> = Rc::new(RefCell::new(None));
    let trigger_update_check: Rc<dyn Fn(bool)> = {
        let st = state.clone();
        let s = settings.clone();
        let ov = toast_overlay.clone();
        Rc::new(move |manual: bool| {
            let Some(c_dir) = cache_dir() else {
                if manual {
                    show_toast(&ov, "Cache directory unavailable");
                }
                return;
            };
            let (rt, tx) = {
                let g = st.borrow();
                (g.rt.clone(), g.ui_tx.clone())
            };
            let skipped = if manual {
                None
            } else {
                s.borrow().skipped_version.clone()
            };
            if manual {
                show_toast(&ov, "Checking GitHub Releases…");
            }
            rt.spawn(async move {
                let res = check_for_update(
                    env!("CARGO_PKG_VERSION"),
                    &c_dir,
                    skipped.as_deref(),
                    manual,
                )
                .await
                .map_err(|e| e.to_string());
                let _ = tx.send(UiEvent::UpdateCheckFinished {
                    manual,
                    result: res,
                });
            });
        })
    };

    {
        let rel_slot = latest_release_slot.clone();
        let banner = update_banner.clone();
        let ov = toast_overlay.clone();
        let s = settings.clone();
        let win = window.clone();
        update_banner.connect_button_clicked(move |_| {
            let Some(rel) = rel_slot.borrow().clone() else {
                return;
            };
            let kind = detect_install_kind();
            let guidance = upgrade_guidance(&kind, &rel.html_url);
            let dialog = adw::MessageDialog::builder()
                .transient_for(&win)
                .modal(true)
                .heading(format!("SFF {} Available", rel.tag_name))
                .body(format!("{guidance}\n\nRelease: {}", rel.html_url))
                .build();
            dialog.add_response("later", "Later");
            dialog.add_response("skip", "Skip Version");
            dialog.add_response("open", "Open Release Page");
            dialog.set_response_appearance("open", adw::ResponseAppearance::Suggested);
            let rel_url = rel.html_url.clone();
            let rel_tag = rel.tag_name.clone();
            let s2 = s.clone();
            let b2 = banner.clone();
            let ov2 = ov.clone();
            dialog.connect_response(None, move |_, resp| match resp {
                "open" => {
                    let _ = std::process::Command::new("xdg-open").arg(&rel_url).spawn();
                }
                "skip" => {
                    let mut g = s2.borrow_mut();
                    g.skipped_version = Some(rel_tag.clone());
                    if let Some(cfg) = config_dir() {
                        let _ = g.save(&cfg);
                    }
                    b2.set_revealed(false);
                    show_toast(&ov2, &format!("Skipped {rel_tag}"));
                }
                _ => {}
            });
            dialog.present();
        });
    }

    // ---------- SETTINGS TAB (5th tab, Idea 3) ----------
    let on_check_manual = {
        let f = trigger_update_check.clone();
        Rc::new(move || f(true))
    };
    let on_settings_changed = Rc::new(|_s: &Settings| {});
    let settings_page = settings_page::build_settings_page(
        &window,
        &toast_overlay,
        settings.clone(),
        log_handle,
        on_check_manual,
        on_settings_changed,
    );
    stack.add_titled_with_icon(
        &settings_page.widget,
        Some("settings"),
        "Settings",
        "emblem-system-symbolic",
    );

    // Expose callback so subsequent `connect_open` calls queue files into the open window.
    {
        let st_q = state.clone();
        let fl_q = files_list.clone();
        let stk_q = stack.clone();
        let ov_q = toast_overlay.clone();
        let win_q = window.clone();
        *queue_cb_slot.borrow_mut() = Some(Rc::new(move |paths: Vec<PathBuf>| {
            let mut added = 0usize;
            let mut guard = st_q.borrow_mut();
            for p in paths {
                if p.is_file() && !guard.selected_files.contains(&p) {
                    guard.selected_files.push(p);
                    added += 1;
                }
            }
            rebuild_selected_files(&fl_q, &guard.selected_files);
            stk_q.set_visible_child_name("send");
            win_q.present();
            if added > 0 {
                show_toast(&ov_q, &format!("Queued {added} file(s) from launcher"));
            }
        }));
    }

    // ---------- BUTTON HANDLERS ----------
    {
        let st = state.clone();
        let fl = files_list.clone();
        let win = window.clone();
        choose_btn.connect_clicked(move |_| {
            let dialog = gtk4::FileDialog::builder().title("Choose files to send").build();
            let st2 = st.clone();
            let fl2 = fl.clone();
            dialog.open_multiple(Some(&win), gio::Cancellable::NONE, move |res| {
                if let Ok(model) = res {
                    let mut guard = st2.borrow_mut();
                    for i in 0..model.n_items() {
                        if let Some(obj) = model.item(i)
                            && let Ok(file) = obj.downcast::<gio::File>()
                            && let Some(path) = file.path()
                            && !guard.selected_files.contains(&path)
                        {
                            guard.selected_files.push(path);
                        }
                    }
                    rebuild_selected_files(&fl2, &guard.selected_files);
                }
            });
        });
    }

    {
        let st = state.clone();
        let fl = files_list.clone();
        clear_files_btn.connect_clicked(move |_| {
            let mut guard = st.borrow_mut();
            guard.selected_files.clear();
            rebuild_selected_files(&fl, &[]);
        });
    }

    {
        let st = state.clone();
        let ov = toast_overlay.clone();
        let te = target_entry.clone();
        clip_btn.connect_clicked(move |_| {
            let target = te.text().to_string();
            if target.trim().is_empty() {
                show_toast(&ov, "Enter or select a target peer first");
                return;
            }
            let (rt, id_opt, peers, tx) = {
                let g = st.borrow();
                (g.rt.clone(), g.identity.clone(), g.peers.clone(), g.ui_tx.clone())
            };
            let mut store_tmp = PeerStore::default();
            store_tmp.peers = peers;
            let (ip, label, expected_fp) = if let Some(p) = store_tmp.resolve(&target) {
                (p.ip.clone(), p.alias.clone(), p.fingerprint.clone())
            } else {
                match parse_peer_addr(&target, DEFAULT_FAST_PORT) {
                    Ok((ip, _)) => (ip.clone(), ip, None),
                    Err(e) => {
                        show_toast(&ov, &format!("Invalid target: {e}"));
                        return;
                    }
                }
            };
            let Some(expected_fp) = expected_fp else {
                show_toast(
                    &ov,
                    "Clipboard send requires a peer with a known SHA-256 fingerprint (discover or pin peer first)",
                );
                return;
            };
            let Some(id) = id_opt else {
                show_toast(&ov, "Device identity unavailable");
                return;
            };
            let addr = if ip.contains(':') && !ip.starts_with('[') {
                format!("[{ip}]:{DEFAULT_FAST_PORT}")
            } else {
                format!("{ip}:{DEFAULT_FAST_PORT}")
            };
            let alias = id.alias.clone();
            let Some(display) = gdk::Display::default() else {
                show_toast(&ov, "Clipboard unavailable");
                return;
            };
            let ov2 = ov.clone();
            display
                .clipboard()
                .read_text_async(gio::Cancellable::NONE, move |res| match res {
                    Ok(Some(text)) if !text.is_empty() => {
                        let body = text.to_string();
                        let len = body.len();
                        let tx2 = tx.clone();
                        let label2 = label.clone();
                        let id2 = id.clone();
                        let fp2 = expected_fp.clone();
                        rt.spawn(async move {
                            let r = send_text_fast(
                                &id2,
                                &addr,
                                Some(&fp2),
                                None,
                                &alias,
                                &body,
                            )
                            .await
                            .map(|()| {
                                format!(
                                    "Sent {len} bytes of clipboard text over pinned mTLS to {label2}"
                                )
                            })
                            .map_err(|e| e.to_string());
                            let _ = tx2.send(UiEvent::ClipboardFinished { result: r });
                        });
                    }
                    _ => show_toast(&ov2, "Clipboard has no text to send"),
                });
        });
    }

    {
        let st = state.clone();
        let sr = save_row.clone();
        let win = window.clone();
        pick_dir_btn.connect_clicked(move |_| {
            let dialog = gtk4::FileDialog::builder().title("Choose save folder").build();
            let st2 = st.clone();
            let sr2 = sr.clone();
            dialog.select_folder(Some(&win), gio::Cancellable::NONE, move |res| {
                if let Ok(file) = res
                    && let Some(path) = file.path()
                {
                    sr2.set_subtitle(&path.display().to_string());
                    st2.borrow_mut().save_dir = path;
                }
            });
        });
    }

    {
        let st = state.clone();
        let ov = toast_overlay.clone();
        let btn = discover_btn.clone();
        discover_btn.connect_clicked(move |_| {
            let (rt, id_opt, d_dir, pin_if, tx) = {
                let g = st.borrow();
                (
                    g.rt.clone(),
                    g.identity.clone(),
                    g.data_dir.clone(),
                    g.pinned_interface.clone(),
                    g.ui_tx.clone(),
                )
            };
            let Some(id) = id_opt else {
                show_toast(&ov, "Device identity unavailable");
                return;
            };
            btn.set_sensitive(false);
            show_toast(&ov, "Scanning LAN via UDP multicast…");
            rt.spawn(async move {
                let mut store = d_dir
                    .as_ref()
                    .and_then(|d| PeerStore::load(d).ok())
                    .unwrap_or_default();
                let res = discover_peers_v2(
                    &id,
                    DEFAULT_PORT,
                    ProtocolType::Https,
                    pin_if.as_deref(),
                    true,
                    Duration::from_secs(3),
                    &mut store,
                )
                .await;
                let _ = store.save();
                match res {
                    Ok(_) => {
                        let _ = tx.send(UiEvent::PeersDiscovered {
                            peers: store.peers,
                            error: None,
                        });
                    }
                    Err(err) => {
                        let _ = tx.send(UiEvent::PeersDiscovered {
                            peers: store.peers,
                            error: Some(err.to_string()),
                        });
                    }
                }
            });
        });
    }

    {
        let st = state.clone();
        let ov = toast_overlay.clone();
        let te = target_entry.clone();
        let sb = send_btn.clone();
        let pb = send_progress.clone();
        let sl = send_stats_label.clone();
        send_btn.connect_clicked(move |_| {
            let target = te.text().to_string();
            if target.trim().is_empty() {
                show_toast(&ov, "Enter or select a target peer first");
                return;
            }
            let (rt, id_opt, files, peers, pin_if, tx, sending) = {
                let g = st.borrow();
                (
                    g.rt.clone(),
                    g.identity.clone(),
                    g.selected_files.clone(),
                    g.peers.clone(),
                    g.pinned_interface.clone(),
                    g.ui_tx.clone(),
                    g.sending,
                )
            };
            if sending {
                return;
            }
            if files.is_empty() {
                show_toast(&ov, "Choose or drop at least one file");
                return;
            }
            let Some(id) = id_opt else {
                show_toast(&ov, "Device identity unavailable");
                return;
            };

            let mut store_tmp = PeerStore::default();
            store_tmp.peers = peers;
            let (ip, port, proto, fp, label) = if let Some(p) = store_tmp.resolve(&target) {
                (
                    p.ip.clone(),
                    p.port,
                    p.protocol,
                    p.fingerprint.clone(),
                    p.alias.clone(),
                )
            } else {
                match parse_peer_addr(&target, DEFAULT_PORT) {
                    Ok((ip, port)) => (ip.clone(), port, ProtocolType::Https, None, ip),
                    Err(e) => {
                        show_toast(&ov, &format!("Invalid target: {e}"));
                        return;
                    }
                }
            };

            st.borrow_mut().sending = true;
            sb.set_sensitive(false);
            pb.set_fraction(0.0);
            pb.set_visible(true);
            sl.set_text("Connecting…");
            sl.set_visible(true);

            let tx_prog = tx.clone();
            let sent_paths = files.clone();
            rt.spawn(async move {
                let allow_fallback = fp.is_none() && proto == ProtocolType::Https;
                let res = send_files_v2(
                    &id,
                    SendOptions {
                        ip,
                        port,
                        protocol: proto,
                        http_fallback: allow_fallback,
                        expected_fingerprint: fp,
                        pin: None,
                        local_port: DEFAULT_PORT,
                        interface: pin_if,
                    },
                    &files,
                    move |done, total, bps, eta| {
                        let _ = tx_prog.send(UiEvent::SendProgress {
                            done,
                            total,
                            bps,
                            eta,
                        });
                    },
                )
                .await;
                let msg = res
                    .map(|o| {
                        (
                            o.files_sent,
                            o.total_bytes,
                            o.average_bps,
                            label,
                            sent_paths,
                            o.peer_fingerprint,
                            o.protocol_used,
                        )
                    })
                    .map_err(|e| e.to_string());
                let _ = tx.send(UiEvent::SendFinished { result: msg });
            });
        });
    }

    {
        let st = state.clone();
        let ov = toast_overlay.clone();
        let tb = toggle_btn.clone();
        let aa = auto_accept_row.clone();
        let hm = http_mode_row.clone();
        toggle_btn.connect_clicked(move |_| {
            let (rt, id_opt, d_dir, pin_if, save_dir, policy, srv_slot, tx, listening) = {
                let g = st.borrow();
                (
                    g.rt.clone(),
                    g.identity.clone(),
                    g.data_dir.clone(),
                    g.pinned_interface.clone(),
                    g.save_dir.clone(),
                    g.conflict_policy,
                    g.server.clone().unwrap(),
                    g.ui_tx.clone(),
                    g.listening,
                )
            };
            tb.set_sensitive(false);
            if listening {
                rt.spawn(async move {
                    let old = srv_slot.lock().await.take();
                    if let Some(s) = old {
                        s.stop().await;
                    }
                    let _ = tx.send(UiEvent::ServerState {
                        running: false,
                        port: DEFAULT_PORT,
                        protocol: ProtocolType::Https,
                        multicast: false,
                        error: None,
                    });
                });
            } else {
                let Some(id) = id_opt else {
                    tb.set_sensitive(true);
                    show_toast(&ov, "Device identity unavailable");
                    return;
                };
                let protocol = if hm.is_active() {
                    ProtocolType::Http
                } else {
                    ProtocolType::Https
                };
                let auto_accept = aa.is_active();
                rt.spawn(async move {
                    let peer_store = d_dir
                        .as_ref()
                        .and_then(|d| PeerStore::load(d).ok())
                        .map(|s| Arc::new(TokioMutex::new(s)));
                    let (recv_tx, mut recv_rx) = tokio::sync::mpsc::channel(32);
                    let (approval_tx, mut approval_rx) = tokio::sync::mpsc::channel(16);
                    match start_receive_server_with_approval(
                        id,
                        ReceiveServerOptions {
                            port: DEFAULT_PORT,
                            protocol,
                            pin_interface: pin_if,
                            save_dir,
                            pin: None,
                            enable_multicast: true,
                            auto_accept,
                            conflict_policy: policy,
                        },
                        peer_store,
                        Some(recv_tx),
                        Some(approval_tx),
                    )
                    .await
                    {
                        Ok(server) => {
                            let port = server.port;
                            let mc = server.multicast.is_some();
                            let proto = server.protocol;
                            *srv_slot.lock().await = Some(server);
                            let _ = tx.send(UiEvent::ServerState {
                                running: true,
                                port,
                                protocol: proto,
                                multicast: mc,
                                error: None,
                            });
                            let tx_approve = tx.clone();
                            tokio::spawn(async move {
                                while let Some(prompt) = approval_rx.recv().await {
                                    if tx_approve.send(UiEvent::IncomingTransfer(prompt)).is_err() {
                                        break;
                                    }
                                }
                            });
                            while let Some(f) = recv_rx.recv().await {
                                let _ = tx.send(UiEvent::FileReceived {
                                    file_name: f.file_name,
                                    path: f.path,
                                    bytes: f.bytes,
                                    blake3_hex: f.blake3_hex,
                                });
                            }
                        }
                        Err(err) => {
                            let _ = tx.send(UiEvent::ServerState {
                                running: false,
                                port: DEFAULT_PORT,
                                protocol,
                                multicast: false,
                                error: Some(err.to_string()),
                            });
                        }
                    }
                });
            }
        });
    }

    {
        let st = state.clone();
        let hl = hist_list.clone();
        search_entry.connect_search_changed(move |entry| {
            let q = entry.text().to_string();
            rebuild_history_rows(&hl, &st.borrow().history, &q);
        });
    }

    {
        let st = state.clone();
        let hl = hist_list.clone();
        let ov = toast_overlay.clone();
        clear_hist_btn.connect_clicked(move |_| {
            let mut guard = st.borrow_mut();
            guard.history.clear();
            let _ = guard.history.save();
            rebuild_history_rows(&hl, &guard.history, "");
            show_toast(&ov, "History cleared");
        });
    }

    // ---------- EVENT PUMP (80 ms GLib loop) ----------
    let st_pump = state.clone();
    let app_pump = app.clone();
    let win_pump = window.clone();
    let ov_pump = toast_overlay.clone();
    let pl_pump = peers_list.clone();
    let te_pump = target_entry.clone();
    let db_pump = discover_btn.clone();
    let sb_pump = send_btn.clone();
    let pb_pump = send_progress.clone();
    let sl_pump = send_stats_label.clone();
    let tb_pump = toggle_btn.clone();
    let rd_pump = recv_dot.clone();
    let rp_pump = recv_status_pill.clone();
    let rl_pump = recent_list.clone();
    let hl_pump = hist_list.clone();
    let se_pump = search_entry.clone();
    let settings_pump = settings.clone();
    let received_any = Rc::new(RefCell::new(false));

    glib::timeout_add_local(Duration::from_millis(80), move || {
        while let Ok(evt) = ui_rx.try_recv() {
            match evt {
                UiEvent::PeersDiscovered { peers, error } => {
                    db_pump.set_sensitive(true);
                    let count = peers.len();
                    st_pump.borrow_mut().peers = peers;
                    rebuild_peer_rows(&pl_pump, &st_pump.borrow().peers, &te_pump, &ov_pump);
                    if let Some(err) = error {
                        show_toast(&ov_pump, &format!("Discovery issue: {err}"));
                    } else {
                        show_toast(&ov_pump, &format!("{count} peer(s) available"));
                    }
                }
                UiEvent::SendProgress {
                    done,
                    total,
                    bps,
                    eta,
                } => {
                    let frac = if total > 0 {
                        (done as f64 / total as f64).clamp(0.0, 1.0)
                    } else {
                        1.0
                    };
                    pb_pump.set_fraction(frac);
                    sl_pump.set_text(&format!(
                        "{:.1}% · {}/{} · {} · ETA {}",
                        frac * 100.0,
                        format_bytes_mb(done),
                        format_bytes_mb(total),
                        format_speed_mbps(bps),
                        format_eta(eta)
                    ));
                }
                UiEvent::SendFinished { result } => {
                    sb_pump.set_sensitive(true);
                    st_pump.borrow_mut().sending = false;
                    match result {
                        Ok((count, bytes, avg_bps, label, paths, _fp, proto_used)) => {
                            pb_pump.set_fraction(1.0);
                            if count == 0 {
                                sl_pump.set_text("Skipped identical (0 bytes sent)");
                                show_toast(&ov_pump, "Skipped identical file(s)");
                            } else {
                                let proto_note = if proto_used == ProtocolType::Http {
                                    " via unencrypted HTTP (no TLS pinning)"
                                } else {
                                    " via HTTPS"
                                };
                                let msg = format!(
                                    "Sent {count} file(s) ({}) to {label}{proto_note} at {}",
                                    format_bytes_mb(bytes),
                                    format_speed_mbps(avg_bps)
                                );
                                sl_pump.set_text(&msg);
                                show_toast(&ov_pump, &msg);
                                send_desktop_notification(&app_pump, "SFF — Sent", &msg);

                                let mut guard = st_pump.borrow_mut();
                                for p in paths {
                                    let fname = p
                                        .file_name()
                                        .map(|n| n.to_string_lossy().into_owned())
                                        .unwrap_or_default();
                                    let sz = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                                    guard.history.push(HistoryEntry {
                                        id: uuid::Uuid::new_v4().to_string(),
                                        direction: TransferDirection::Sent,
                                        peer_alias: label.clone(),
                                        file_name: fname,
                                        path: p,
                                        bytes: sz,
                                        average_bps: avg_bps,
                                        blake3_hex: None,
                                        timestamp_unix: now_unix(),
                                    });
                                }
                                let _ = guard.history.save();
                                rebuild_history_rows(
                                    &hl_pump,
                                    &guard.history,
                                    &se_pump.text(),
                                );
                            }
                        }
                        Err(err) => {
                            pb_pump.set_visible(false);
                            sl_pump.set_text(&format!("Error: {err}"));
                            show_toast(&ov_pump, &format!("Send failed: {err}"));
                        }
                    }
                }
                UiEvent::ClipboardFinished { result } => match result {
                    Ok(msg) => show_toast(&ov_pump, &msg),
                    Err(err) => show_toast(&ov_pump, &format!("Clipboard send failed: {err}")),
                },
                UiEvent::ServerState {
                    running,
                    port,
                    protocol,
                    multicast,
                    error,
                } => {
                    tb_pump.set_sensitive(true);
                    st_pump.borrow_mut().listening = running;
                    if running {
                        rd_pump.remove_css_class("sff-dot-idle");
                        rd_pump.add_css_class("sff-dot");
                        rp_pump.set_text(&format!(
                            "{} :{port}{}",
                            protocol.as_str(),
                            if multicast { " · mc" } else { "" }
                        ));
                        rp_pump.remove_css_class("sff-pill");
                        rp_pump.add_css_class("sff-pill-red");
                        tb_pump.set_label("Stop Listening");
                        show_toast(&ov_pump, &format!("Listening on port {port}"));
                    } else {
                        rd_pump.remove_css_class("sff-dot");
                        rd_pump.add_css_class("sff-dot-idle");
                        rp_pump.set_text("stopped");
                        rp_pump.remove_css_class("sff-pill-red");
                        rp_pump.add_css_class("sff-pill");
                        tb_pump.set_label("Start Listening");
                        if let Some(err) = error {
                            show_toast(&ov_pump, &format!("Listener error: {err}"));
                        } else {
                            show_toast(&ov_pump, "Stopped listening");
                        }
                    }
                }
                UiEvent::IncomingTransfer(prompt) => {
                    let verify_line = if prompt.sender_verified {
                        let short_fp: String = prompt
                            .sender_fingerprint
                            .as_deref()
                            .unwrap_or("")
                            .chars()
                            .take(16)
                            .collect();
                        format!("mTLS verified ({short_fp}…)")
                    } else {
                        format!(
                            "Unverified sender ({} — no mTLS certificate)",
                            prompt.protocol.as_str()
                        )
                    };
                    let preview_limit = 5usize;
                    let mut preview: Vec<String> = prompt
                        .file_names
                        .iter()
                        .take(preview_limit)
                        .cloned()
                        .collect();
                    if prompt.file_names.len() > preview_limit {
                        preview.push(format!(
                            "… and {} more",
                            prompt.file_names.len() - preview_limit
                        ));
                    }
                    let body = format!(
                        "From: {} ({})\nSecurity: {verify_line}\nFiles: {} ({})\n\n{}",
                        prompt.sender_alias,
                        prompt.sender_ip,
                        prompt.file_names.len(),
                        format_bytes_mb(prompt.total_bytes),
                        preview.join("\n")
                    );
                    let dialog = adw::MessageDialog::builder()
                        .transient_for(&win_pump)
                        .modal(true)
                        .heading("Incoming Transfer Request")
                        .body(body)
                        .build();
                    dialog.add_response("decline", "Decline");
                    dialog.add_response("accept", "Accept");
                    dialog.set_default_response(Some("decline"));
                    dialog.set_close_response("decline");
                    dialog.set_response_appearance("accept", adw::ResponseAppearance::Suggested);
                    let responder = Rc::new(RefCell::new(Some(prompt.respond_tx)));
                    let ov_dlg = ov_pump.clone();
                    let alias_dlg = prompt.sender_alias.clone();
                    let cancel_dlg = prompt.cancel.clone();
                    let closed_flag = Rc::new(RefCell::new(false));
                    let closed_resp = closed_flag.clone();
                    dialog.connect_response(None, move |_, resp| {
                        *closed_resp.borrow_mut() = true;
                        let accepted = resp == "accept";
                        if let Some(tx) = responder.borrow_mut().take() {
                            let _ = tx.send(accepted);
                        }
                        if !accepted && !cancel_dlg.is_cancelled() {
                            show_toast(&ov_dlg, &format!("Declined transfer from {alias_dlg}"));
                        }
                    });
                    // Auto-dismiss modal dialog if the prompt times out or the sender aborts.
                    let dlg_watch = dialog.clone();
                    let cancel_watch = prompt.cancel;
                    let closed_watch = closed_flag;
                    let ov_watch = ov_pump.clone();
                    let alias_watch = prompt.sender_alias;
                    glib::timeout_add_local(Duration::from_millis(100), move || {
                        if *closed_watch.borrow() {
                            return glib::ControlFlow::Break;
                        }
                        if cancel_watch.is_cancelled() {
                            *closed_watch.borrow_mut() = true;
                            dlg_watch.close();
                            show_toast(
                                &ov_watch,
                                &format!(
                                    "Transfer request from {alias_watch} timed out or cancelled"
                                ),
                            );
                            return glib::ControlFlow::Break;
                        }
                        glib::ControlFlow::Continue
                    });
                    dialog.present();
                }
                UiEvent::FileReceived {
                    file_name,
                    path,
                    bytes,
                    blake3_hex,
                } => {
                    if !*received_any.borrow() {
                        clear_listbox(&rl_pump);
                        *received_any.borrow_mut() = true;
                    }
                    let row = adw::ActionRow::builder()
                        .title(&file_name)
                        .subtitle(format!(
                            "{} · blake3:{}",
                            format_bytes_mb(bytes),
                            &blake3_hex[..blake3_hex.len().min(12)]
                        ))
                        .build();
                    row.add_suffix(&make_pill("saved", true));
                    rl_pump.prepend(&row);

                    let msg = format!("Received {file_name} ({})", format_bytes_mb(bytes));
                    show_toast(&ov_pump, &msg);
                    send_desktop_notification(&app_pump, "SFF — Received", &msg);

                    let mut guard = st_pump.borrow_mut();
                    guard.history.push(HistoryEntry {
                        id: uuid::Uuid::new_v4().to_string(),
                        direction: TransferDirection::Received,
                        peer_alias: "LAN peer".to_string(),
                        file_name,
                        path,
                        bytes,
                        average_bps: 0.0,
                        blake3_hex: Some(blake3_hex),
                        timestamp_unix: now_unix(),
                    });
                    let _ = guard.history.save();
                    rebuild_history_rows(&hl_pump, &guard.history, &se_pump.text());
                }
                UiEvent::UpdateCheckFinished { manual, result } => match result {
                    Ok(UpdateStatus::UpdateAvailable { release, .. }) => {
                        let tag = release.tag_name.clone();
                        *latest_release_slot.borrow_mut() = Some(release);
                        update_banner.set_title(&format!("New SFF release available: {tag}"));
                        update_banner.set_revealed(true);
                        if settings_pump.borrow().desktop_notifications {
                            send_desktop_notification(
                                &app_pump,
                                "SFF Update Available",
                                &format!("Version {tag} is available on GitHub."),
                            );
                        }
                    }
                    Ok(UpdateStatus::UpToDate { current }) => {
                        if manual {
                            show_toast(&ov_pump, &format!("SFF {current} is up to date"));
                        }
                    }
                    Ok(UpdateStatus::NoReleasesPublished) => {
                        if manual {
                            show_toast(&ov_pump, "No published GitHub releases yet");
                        }
                    }
                    Ok(UpdateStatus::Skipped { tag, .. }) => {
                        if manual {
                            show_toast(&ov_pump, &format!("Latest release {tag} is skipped"));
                        }
                    }
                    Err(err) => {
                        if manual {
                            show_toast(&ov_pump, &format!("Update check failed: {err}"));
                        }
                    }
                },
            }
        }
        glib::ControlFlow::Continue
    });

    // Non-blocking startup update check (24h cooldown enforced in updater).
    if settings.borrow().auto_check_updates {
        trigger_update_check(false);
    }

    // Gracefully stop listener if window closes.
    let st_close = state.clone();
    window.connect_close_request(move |_| {
        let rt_opt = {
            let g = st_close.borrow();
            if g.listening {
                Some((g.rt.clone(), g.server.clone().unwrap()))
            } else {
                None
            }
        };
        if let Some((rt, slot)) = rt_opt {
            rt.block_on(async {
                if let Some(s) = slot.lock().await.take() {
                    s.stop().await;
                }
            });
        }
        glib::Propagation::Proceed
    });

    window.present();
}

fn main() -> glib::ExitCode {
    let settings_val = config_dir()
        .map(|d| Settings::load(&d))
        .unwrap_or_default();
    let log_handle = default_log_dir().map(|dir| {
        let (layer, handle) = SffLogLayer::new(
            dir,
            settings_val.error_logging_enabled,
            settings_val.redact_network_details,
        );
        let _ = tracing_subscriber::registry().with(layer).try_init();
        handle
    });
    let settings = Rc::new(RefCell::new(settings_val));
    let queue_cb_slot: FileQueueCallback = Rc::new(RefCell::new(None));

    let app = adw::Application::builder()
        .application_id(APP_ID)
        .flags(gio::ApplicationFlags::HANDLES_OPEN)
        .build();

    {
        let s = settings.clone();
        let lh = log_handle.clone();
        let q = queue_cb_slot.clone();
        app.connect_activate(move |app| {
            if let Some(win) = app.active_window() {
                win.present();
            } else {
                build_ui(app, Vec::new(), s.clone(), lh.clone(), &q);
            }
        });
    }

    {
        let s = settings.clone();
        let lh = log_handle.clone();
        let q = queue_cb_slot.clone();
        app.connect_open(move |app, files, _| {
            let paths: Vec<PathBuf> = files
                .iter()
                .filter_map(|f| f.path())
                .filter(|p| p.is_file())
                .collect();
            if let Some(cb) = q.borrow().as_ref() {
                cb(paths);
            } else {
                build_ui(app, paths, s.clone(), lh.clone(), &q);
            }
        });
    }

    app.run()
}
