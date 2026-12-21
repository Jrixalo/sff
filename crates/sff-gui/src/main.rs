mod settings_page;

use gtk4::gdk;
use gtk4::gdk_pixbuf::Pixbuf;
use gtk4::gio::{self, MemoryInputStream};
use gtk4::glib;
use gtk4::prelude::*;
use libadwaita as adw;
use libadwaita::prelude::*;
use sff_core::device_cert::DeviceIdentity;
use sff_core::dir_transfer::{
    CancellationToken, DirTransferOptions, send_directory_resumable,
};
use sff_core::env_detect::detect_install_kind;
use sff_core::fast_mode::{DEFAULT_FAST_PORT, collect_entries, send_text_fast};
use sff_core::history::{HistoryEntry, HistoryStore, TransferDirection};
use sff_core::identity::{
    APP_ID, DEFAULT_PORT, FULL_NAME, SHORT_NAME, cache_dir, config_dir, data_dir,
};
use sff_core::integrity::ConflictPolicy;
use sff_core::localsend::model::discovery::ProtocolType;
use sff_core::logging::{LogHandle, SffLogLayer, default_log_dir};
use sff_core::net_diag::{
    DiagnosticsReport, FirewallStatus, NetInterfaceInfo, collect_diagnostics,
};
use sff_core::peers::{PeerRecord, PeerStore, now_unix, parse_peer_addr};
use sff_core::protocol::{
    IncomingTransferPrompt, ReceiveServerOptions, RunningReceiveServer, SendOptions,
    discover_peers_v2, format_url_host, send_files_v2, start_receive_server_with_approval,
};
use sff_core::settings::Settings;
use sff_core::stats::{format_bytes_mb, format_eta, format_speed_mbps};
use sff_core::updater::{ReleaseInfo, UpdateStatus, check_for_update, upgrade_guidance};
use std::cell::{Cell, RefCell};
use std::ffi::OsString;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::{Arc, mpsc};
use std::time::Duration;
use tokio::sync::Mutex as TokioMutex;
use tracing_subscriber::prelude::*;

const THEME_CSS: &str = include_str!("style.css");
const APP_MARK_SVG: &[u8] = include_bytes!("../../../assets/sff-mark.svg");

/// Off-screen screenshot support for #26 / Flathub: when `SFF_SCREENSHOT_DIR`
/// is set, the window snapshot of every stack page is written there as PNG
/// and the app quits. Inert in normal use.
fn screenshot_one_page(
    window: &adw::ApplicationWindow,
    renderer: &gtk4::gsk::Renderer,
    page: &str,
    out_dir: &std::path::Path,
) -> bool {
    use gtk4::gdk::prelude::PaintableExt;
    use gtk4::gsk::prelude::GskRendererExt;
    let width = window.width().max(1) as f64;
    let height = window.height().max(1) as f64;
    let paintable = gtk4::WidgetPaintable::new(Some(window));
    let snapshot = gtk4::Snapshot::new();
    paintable.snapshot(&snapshot, width, height);
    let Some(node) = snapshot.to_node() else {
        eprintln!("screenshot {page}: empty render node");
        return false;
    };
    let texture = renderer.render_texture(&node, None);
    let path = out_dir.join(format!("sff-{page}.png"));
    match texture.save_to_png(&path) {
        Ok(()) => {
            eprintln!(
                "screenshot {page}: {} ({}x{})",
                path.display(),
                texture.width(),
                texture.height()
            );
            true
        }
        Err(e) => {
            eprintln!("screenshot {page}: save failed: {e}");
            false
        }
    }
}

fn maybe_capture_screenshots(window: adw::ApplicationWindow, stack: adw::ViewStack) {
    use gtk4::gsk::prelude::GskRendererExt;
    let Ok(dir) = std::env::var("SFF_SCREENSHOT_DIR") else {
        return;
    };
    let out_dir = std::path::PathBuf::from(dir);
    if std::fs::create_dir_all(&out_dir).is_err() {
        eprintln!("screenshot: cannot create {}", out_dir.display());
        return;
    }
    let pages = ["send", "receive", "history", "network", "settings"];
    let win = window.clone();
    let stk = stack.clone();
    let mut attempts = 0u32;
    // Delay past the 3 s toast timeout so no toast overlays the shots.
    glib::timeout_add_local(std::time::Duration::from_millis(3500), move || {
        attempts += 1;
        let Some(display) = gdk::Display::default() else {
            eprintln!("screenshot: no display");
            return glib::ControlFlow::Break;
        };
        // Prefer the window's own surface; fall back to a display renderer
        // (Broadway surfaces may not materialise until a client connects).
        let renderer = match win.surface() {
            Some(surface) => gtk4::gsk::Renderer::for_surface(&surface),
            None => {
                eprintln!("screenshot: no surface yet (attempt {attempts}) w={} h={}", win.width(), win.height());
                None
            }
        };
        let Some(renderer) = renderer else {
            if attempts >= 20 {
                eprintln!("screenshot: giving up after {attempts} attempts");
                return glib::ControlFlow::Break;
            }
            return glib::ControlFlow::Continue;
        };
        eprintln!("screenshot: renderer ready attempt={attempts} {}x{}", win.width(), win.height());
        if !renderer.is_realized() && renderer.realize_for_display(&display).is_err() {
            eprintln!("screenshot: renderer realize failed");
            return glib::ControlFlow::Break;
        }
        let mut ok = true;
        for page in pages {
            stk.set_visible_child_name(page);
            // Let the stack transition/layout settle before snapshotting.
            let ctx = glib::MainContext::default();
            let deadline = std::time::Instant::now() + std::time::Duration::from_millis(300);
            while std::time::Instant::now() < deadline {
                while ctx.pending() {
                    ctx.iteration(false);
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            ok &= screenshot_one_page(&win, &renderer, page, &out_dir);
        }
        eprintln!(
            "screenshot: done ok={ok} dir={}",
            out_dir.display()
        );
        if let Some(app) = win.application() {
            app.quit();
        }
        glib::ControlFlow::Break
    });
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ListenerState {
    Stopped,
    Starting,
    Running,
    Stopping,
}

#[derive(Debug, Clone)]
struct QueuedFile {
    path: PathBuf,
    size: Option<u64>,
    is_dir: bool,
}

struct SendOutcomeUi {
    files_sent: usize,
    skipped_files: usize,
    directories_created: u64,
    total_bytes: u64,
    average_bps: f64,
    label: String,
    sent_files: Vec<(PathBuf, u64)>,
    protocol_used: ProtocolType,
    via_dir_engine: bool,
}

enum UiEvent {
    BootstrapReady {
        identity: Result<Arc<DeviceIdentity>, String>,
        peers: Vec<PeerRecord>,
        peers_error: Option<String>,
        history: HistoryStore,
        history_error: Option<String>,
    },
    DiagnosticsReady {
        report: DiagnosticsReport,
        notify: bool,
    },
    FilesQueued {
        files: Vec<QueuedFile>,
        skipped_non_local: usize,
        source_label: &'static str,
    },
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
        result: Result<SendOutcomeUi, String>,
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
        sender_alias: String,
        file_name: String,
        path: PathBuf,
        bytes: u64,
        average_bps: f64,
        blake3_hex: String,
    },
    UpdateCheckFinished {
        manual: bool,
        result: Result<UpdateStatus, String>,
    },
    Toast {
        message: String,
    },
    ShutdownComplete,
}

struct SharedState {
    rt: Arc<tokio::runtime::Runtime>,
    identity: Option<Arc<DeviceIdentity>>,
    peer_store: Arc<TokioMutex<PeerStore>>,
    peers: Vec<PeerRecord>,
    history: HistoryStore,
    selected_files: Vec<QueuedFile>,
    pinned_interface: Option<String>,
    save_dir: PathBuf,
    conflict_policy: ConflictPolicy,
    server: Arc<TokioMutex<Option<RunningReceiveServer>>>,
    ui_tx: mpsc::Sender<UiEvent>,
    sending: bool,
    active_send_cancel: Option<CancellationToken>,
    clipboard_sending: bool,
    listener_state: ListenerState,
    closing: bool,
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

/// Resolve a clipboard destination target into `(host, port, label, expected_fingerprint)`.
/// Preserves explicit ports (including IPv6 / scoped IPv6) and inherits known fingerprints
/// when the host IP matches a stored peer.
fn resolve_clipboard_target(
    target: &str,
    peers: &[PeerRecord],
) -> Result<(String, u16, String, Option<String>), String> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Err("Enter or select a target peer first".to_string());
    }
    let mut store_tmp = PeerStore::default();
    store_tmp.peers = peers.to_vec();
    if let Some(p) = store_tmp.resolve(trimmed) {
        return Ok((
            p.ip.clone(),
            DEFAULT_FAST_PORT,
            p.alias.clone(),
            p.fingerprint.clone(),
        ));
    }
    let (ip, port) = parse_peer_addr(trimmed, DEFAULT_FAST_PORT).map_err(|e| e.to_string())?;
    if let Some(p) = store_tmp.resolve(&ip) {
        return Ok((ip, port, p.alias.clone(), p.fingerprint.clone()));
    }
    Ok((ip.clone(), port, ip, None))
}

fn open_external_reaped(rt: &tokio::runtime::Runtime, arg: impl Into<OsString>) {
    let arg = arg.into();
    rt.spawn_blocking(move || {
        let _ = std::process::Command::new("xdg-open").arg(arg).status();
    });
}

fn persist_settings_async(
    rt: &Arc<tokio::runtime::Runtime>,
    settings: Settings,
    ui_tx: mpsc::Sender<UiEvent>,
) {
    let Some(cfg) = config_dir() else {
        let _ = ui_tx.send(UiEvent::Toast {
            message: "Could not resolve config directory to save settings".to_string(),
        });
        return;
    };
    rt.spawn_blocking(move || {
        if let Err(err) = settings.save(&cfg) {
            let _ = ui_tx.send(UiEvent::Toast {
                message: format!("Failed to save settings: {err}"),
            });
        }
    });
}

fn persist_history_async(
    rt: &Arc<tokio::runtime::Runtime>,
    history: &HistoryStore,
    ui_tx: mpsc::Sender<UiEvent>,
) {
    match history.snapshot_for_save() {
        Ok(snap) => {
            rt.spawn(async move {
                if let Err(err) = HistoryStore::persist_snapshot(snap).await {
                    let _ = ui_tx.send(UiEvent::Toast {
                        message: format!("Failed to save transfer history: {err}"),
                    });
                }
            });
        }
        Err(err) => {
            let _ = ui_tx.send(UiEvent::Toast {
                message: format!("Failed to serialize transfer history: {err}"),
            });
        }
    }
}

fn expand_paths_to_queued_files(paths: Vec<PathBuf>) -> (Vec<QueuedFile>, usize) {
    let mut out = Vec::new();
    let mut skipped = 0usize;
    for path in paths {
        match std::fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_symlink() => skipped += 1,
            Ok(meta) if meta.is_file() => {
                out.push(QueuedFile {
                    path,
                    size: Some(meta.len()),
                    is_dir: false,
                });
            }
            Ok(meta) if meta.is_dir() => {
                // Keep directories intact without eagerly walking tens of thousands of files on queue.
                out.push(QueuedFile {
                    path,
                    size: None,
                    is_dir: true,
                });
            }
            _ => skipped += 1,
        }
    }
    (out, skipped)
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
    toast.set_use_markup(false);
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
            .use_markup(false)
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
        let subtitle = format!("{}:{} · {}", peer.ip, peer.port, peer.protocol.as_str());
        let row = adw::ActionRow::builder()
            .title(&peer.alias)
            .subtitle(&subtitle)
            .use_markup(false)
            .activatable(true)
            .build();
        if !tags.is_empty() {
            row.add_suffix(&make_pill(&tags.join(" "), peer.trusted));
        }

        let alias_row = peer.alias.clone();
        let entry_row = target_entry.clone();
        let overlay_row = toast_overlay.clone();
        row.connect_activated(move |_| {
            entry_row.set_text(&alias_row);
            show_toast(&overlay_row, &format!("Target set to {alias_row}"));
        });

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

fn rebuild_selected_files(list: &gtk4::ListBox, files: &[QueuedFile]) {
    clear_listbox(list);
    if files.is_empty() {
        let row = adw::ActionRow::builder()
            .title("No files selected")
            .subtitle("Drop files or folders onto the zone above or click Choose Files")
            .use_markup(false)
            .build();
        list.append(&row);
        return;
    }

    const MAX_VISIBLE_ROWS: usize = 200;
    for item in files.iter().take(MAX_VISIBLE_ROWS) {
        let name = item
            .path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| item.path.display().to_string());
        let badge = if item.is_dir {
            "folder".to_string()
        } else {
            item.size
                .map(format_bytes_mb)
                .unwrap_or_else(|| "unknown".to_string())
        };
        let row = adw::ActionRow::builder()
            .title(&name)
            .subtitle(
                item.path
                    .parent()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default(),
            )
            .use_markup(false)
            .build();
        row.add_suffix(&make_pill(&badge, item.is_dir));
        list.append(&row);
    }
    if files.len() > MAX_VISIBLE_ROWS {
        let row = adw::ActionRow::builder()
            .title(format!("… and {} more item(s)", files.len() - MAX_VISIBLE_ROWS))
            .subtitle("Queued for transfer")
            .use_markup(false)
            .build();
        list.append(&row);
    }
}

fn rebuild_history_rows(
    list: &gtk4::ListBox,
    store: &HistoryStore,
    query: &str,
    rt: &Arc<tokio::runtime::Runtime>,
) {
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
            .use_markup(false)
            .build();
        list.append(&row);
        return;
    }

    for entry in matches {
        let is_recv = entry.direction == TransferDirection::Received;
        let short_hash = entry
            .blake3_hex
            .as_deref()
            .map(|h| format!(" · blake3:{}", truncate_chars(h, 10)))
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
            .use_markup(false)
            .build();
        row.add_suffix(&make_pill(if is_recv { "in" } else { "out" }, is_recv));

        if let Some(parent) = entry.path.parent() {
            let open_btn = gtk4::Button::from_icon_name("folder-open-symbolic");
            open_btn.add_css_class("flat");
            open_btn.set_tooltip_text(Some("Open containing folder"));
            open_btn.set_valign(gtk4::Align::Center);
            let dir = parent.to_path_buf();
            let rt_open = rt.clone();
            open_btn.connect_clicked(move |_| {
                open_external_reaped(&rt_open, dir.as_os_str().to_os_string());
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

#[derive(Debug, Clone, PartialEq, Eq)]
struct InterfaceOption {
    label: String,
    value: Option<String>,
    unavailable: bool,
}

/// Build the interface selector model for the Network tab, preserving any persisted
/// `pinned_interface` even when it is currently disconnected/unavailable instead of
/// silently displaying "Auto (filter bridges)".
fn build_interface_options(
    lan_interfaces: &[NetInterfaceInfo],
    current_pin: Option<&str>,
) -> (Vec<InterfaceOption>, u32, bool) {
    let mut options = vec![InterfaceOption {
        label: "Auto (filter bridges)".to_string(),
        value: None,
        unavailable: false,
    }];
    let mut selected_idx = 0u32;
    let mut pin_found = false;

    for (i, iface) in lan_interfaces.iter().enumerate() {
        options.push(InterfaceOption {
            label: iface.name.clone(),
            value: Some(iface.name.clone()),
            unavailable: false,
        });
        if current_pin == Some(iface.name.as_str()) {
            selected_idx = (i + 1) as u32;
            pin_found = true;
        }
    }

    let mut pin_unavailable = false;
    if let Some(pin) = current_pin.map(str::trim).filter(|s| !s.is_empty())
        && !pin_found
    {
        selected_idx = options.len() as u32;
        options.push(InterfaceOption {
            label: format!("{pin} (unavailable)"),
            value: Some(pin.to_string()),
            unavailable: true,
        });
        pin_unavailable = true;
    }

    (options, selected_idx, pin_unavailable)
}

fn interface_selection_subtitle(option: &InterfaceOption) -> String {
    if option.unavailable {
        let name = option.value.as_deref().unwrap_or(&option.label);
        format!(
            "Pinned interface '{name}' is currently offline or unavailable — reconnect it or switch to Auto"
        )
    } else if option.value.is_some() {
        "Pinned to this active interface for Discover and Receive".to_string()
    } else {
        "Auto skips virtual and container bridges".to_string()
    }
}

fn request_network_diagnostics(state: &Rc<RefCell<SharedState>>, notify: bool) {
    let (rt, tx) = {
        let g = state.borrow();
        (g.rt.clone(), g.ui_tx.clone())
    };
    rt.spawn_blocking(move || {
        let report = collect_diagnostics();
        let _ = tx.send(UiEvent::DiagnosticsReady { report, notify });
    });
}

fn render_network_page(
    container: &gtk4::Box,
    report: &DiagnosticsReport,
    state: &Rc<RefCell<SharedState>>,
    settings: &Rc<RefCell<Settings>>,
    toast_overlay: &adw::ToastOverlay,
) {
    while let Some(child) = container.first_child() {
        container.remove(&child);
    }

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
            .use_markup(false)
            .build();
        alias_row.add_suffix(&make_pill("mTLS", true));

        let fp_row = adw::ActionRow::builder()
            .title("SHA-256 Fingerprint")
            .subtitle(&id.fingerprint)
            .use_markup(false)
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
    let (iface_options, selected_idx, pin_unavailable) =
        build_interface_options(&report.lan_interfaces, current_pin.as_deref());
    let str_refs: Vec<&str> = iface_options.iter().map(|o| o.label.as_str()).collect();
    let pin_model = gtk4::StringList::new(&str_refs);
    let initial_subtitle = iface_options
        .get(selected_idx as usize)
        .map(interface_selection_subtitle)
        .unwrap_or_else(|| "Auto skips virtual and container bridges".to_string());
    let pin_row = adw::ComboRow::builder()
        .title("Active Interface")
        .subtitle(initial_subtitle)
        .use_markup(false)
        .model(&pin_model)
        .selected(selected_idx)
        .build();
    let offline_pill = make_pill("offline", true);
    offline_pill.set_visible(pin_unavailable);
    pin_row.add_suffix(&offline_pill);

    let st_pin = state.clone();
    let s_pin = settings.clone();
    let options_clone = iface_options.clone();
    let ov_pin = toast_overlay.clone();
    let pill_pin = offline_pill.clone();
    pin_row.connect_selected_notify(move |row| {
        let idx = row.selected() as usize;
        let Some(chosen) = options_clone.get(idx) else {
            return;
        };
        row.set_subtitle(&interface_selection_subtitle(chosen));
        pill_pin.set_visible(chosen.unavailable);

        let pinned = chosen.value.clone();
        if st_pin.borrow().pinned_interface == pinned {
            return;
        }
        let label = chosen.label.clone();
        let (rt, tx, listening) = {
            let mut st = st_pin.borrow_mut();
            st.pinned_interface = pinned.clone();
            (
                st.rt.clone(),
                st.ui_tx.clone(),
                st.listener_state == ListenerState::Running,
            )
        };
        let snapshot = {
            let mut g = s_pin.borrow_mut();
            g.pinned_interface = pinned;
            g.clone()
        };
        persist_settings_async(&rt, snapshot, tx);
        if listening {
            show_toast(
                &ov_pin,
                &format!("Interface set to {label} (restart Receive to apply)"),
            );
        } else {
            show_toast(&ov_pin, &format!("Interface set to {label}"));
        }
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
                .use_markup(false)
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
                .use_markup(false)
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
                .use_markup(false)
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
                    status_note.clone().unwrap_or_else(|| fix_command.clone()),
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
        .use_markup(false)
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
    let st_clone = state.clone();
    refresh_btn.connect_clicked(move |btn| {
        btn.set_sensitive(false);
        request_network_diagnostics(&st_clone, true);
    });

    let refresh_wrap = gtk4::Box::new(gtk4::Orientation::Horizontal, 0);
    refresh_wrap.append(&refresh_btn);
    fw_group.add(&refresh_wrap);
    page.add(&fw_group);

    container.append(&page);
}

type FileQueueCallback = Rc<RefCell<Option<Rc<dyn Fn(Vec<PathBuf>, usize)>>>>;

fn build_ui(
    app: &adw::Application,
    initial_files: Vec<PathBuf>,
    initial_skipped_non_local: usize,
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
    let initial_peer_store = d_dir
        .as_deref()
        .map(PeerStore::empty_at)
        .unwrap_or_default();
    let initial_history = d_dir
        .as_deref()
        .map(HistoryStore::empty_at)
        .unwrap_or_default();

    let initial_save_dir = settings.borrow().effective_save_dir();
    let initial_conflict = settings.borrow().conflict_policy;
    let initial_pin = settings.borrow().pinned_interface.clone();

    let (ui_tx, ui_rx) = mpsc::channel::<UiEvent>();
    let shared_peer_store = Arc::new(TokioMutex::new(initial_peer_store));
    let state = Rc::new(RefCell::new(SharedState {
        rt: rt.clone(),
        identity: None,
        peer_store: shared_peer_store.clone(),
        peers: Vec::new(),
        history: initial_history,
        selected_files: Vec::new(),
        pinned_interface: initial_pin,
        save_dir: initial_save_dir,
        conflict_policy: initial_conflict,
        server: Arc::new(TokioMutex::new(None)),
        ui_tx: ui_tx.clone(),
        sending: false,
        active_send_cancel: None,
        clipboard_sending: false,
        listener_state: ListenerState::Stopped,
        closing: false,
    }));

    // Offload identity keygen/load, PeerStore load, HistoryStore load, and initial file sizing.
    {
        let rt_boot = rt.clone();
        let tx_boot = ui_tx.clone();
        let store_boot = shared_peer_store.clone();
        let cfg_boot = cfg_dir.clone();
        let data_boot = d_dir.clone();
        rt_boot.spawn(async move {
            let (id_res, peers_res, hist_res) = tokio::task::spawn_blocking(move || {
                let id_res = match cfg_boot {
                    Some(dir) => DeviceIdentity::load_or_create(&dir, false)
                        .map(Arc::new)
                        .map_err(|e| e.to_string()),
                    None => Err("Config directory unavailable".to_string()),
                };
                let peers_res = match &data_boot {
                    Some(dir) => match PeerStore::load(dir) {
                        Ok(s) => (s, None),
                        Err(err) => (
                            PeerStore::empty_at(dir),
                            Some(format!("Could not load peers.json: {err}")),
                        ),
                    },
                    None => (
                        PeerStore::default(),
                        Some("Data directory unavailable; peer persistence disabled".to_string()),
                    ),
                };
                let hist_res = match &data_boot {
                    Some(dir) => match HistoryStore::load(dir) {
                        Ok(s) => (s, None),
                        Err(err) => (
                            HistoryStore::empty_at(dir),
                            Some(format!("Could not load history.json: {err}")),
                        ),
                    },
                    None => (
                        HistoryStore::default(),
                        Some(
                            "Data directory unavailable; history persistence disabled".to_string(),
                        ),
                    ),
                };
                (id_res, peers_res, hist_res)
            })
            .await
            .unwrap_or_else(|e| {
                (
                    Err(format!("Startup worker panicked: {e}")),
                    (PeerStore::default(), Some(e.to_string())),
                    (HistoryStore::default(), Some(e.to_string())),
                )
            });

            let (loaded_peers_store, peers_error) = peers_res;
            let peers_vec = loaded_peers_store.peers.clone();
            *store_boot.lock().await = loaded_peers_store;
            let (history, history_error) = hist_res;

            let _ = tx_boot.send(UiEvent::BootstrapReady {
                identity: id_res,
                peers: peers_vec,
                peers_error,
                history,
                history_error,
            });
        });
    }

    if !initial_files.is_empty() || initial_skipped_non_local > 0 {
        let tx_init = ui_tx.clone();
        rt.spawn_blocking(move || {
            let (files, skipped_local) = expand_paths_to_queued_files(initial_files);
            let _ = tx_init.send(UiEvent::FilesQueued {
                files,
                skipped_non_local: initial_skipped_non_local + skipped_local,
                source_label: "launcher",
            });
        });
    }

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
    let drop_label = gtk4::Label::new(Some("Drop files or folders here, or pick files to send"));
    drop_label.add_css_class("sff-editorial");
    let pick_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
    pick_row.set_halign(gtk4::Align::Center);
    let choose_btn = gtk4::Button::with_label("Choose Files");
    choose_btn.add_css_class("sff-soft-btn");
    let choose_folder_btn = gtk4::Button::with_label("Choose Folder");
    choose_folder_btn.add_css_class("sff-soft-btn");
    let clear_files_btn = gtk4::Button::with_label("Clear");
    clear_files_btn.add_css_class("sff-soft-btn");
    let clip_btn = gtk4::Button::with_label("Send Clipboard");
    clip_btn.add_css_class("sff-soft-btn");
    pick_row.append(&choose_btn);
    pick_row.append(&choose_folder_btn);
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

    // Explicit opt-in experimental resumable folder engine toggle (OFF by default; LocalSend v2.2 stays default).
    let dir_engine_list = gtk4::ListBox::new();
    dir_engine_list.add_css_class("boxed-list");
    dir_engine_list.set_selection_mode(gtk4::SelectionMode::None);
    let dir_engine_row = adw::SwitchRow::builder()
        .title("Resumable folder engine (experimental mTLS)")
        .subtitle("Off uses standard LocalSend v2.2; On streams folders with checkpoints over peer fast-port (53319)")
        .active(false)
        .build();
    dir_engine_list.append(&dir_engine_row);
    send_card.append(&dir_engine_list);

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
    let cancel_send_btn = gtk4::Button::with_label("Cancel");
    cancel_send_btn.add_css_class("destructive-action");
    cancel_send_btn.set_visible(false);
    target_row.append(&target_entry);
    target_row.append(&discover_btn);
    target_row.append(&send_btn);
    target_row.append(&cancel_send_btn);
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
    rebuild_peer_rows(
        &peers_list,
        &state.borrow().peers,
        &target_entry,
        &toast_overlay,
    );
    send_root.append(&peers_heading);
    send_root.append(&peers_list);

    send_scroll.set_child(Some(&send_root));
    stack.add_titled_with_icon(&send_scroll, Some("send"), "Send", "document-send-symbolic");

    // Drag-and-drop wiring (offloads folder expansion & metadata stat off main thread).
    let drop_target = gtk4::DropTarget::new(gdk::FileList::static_type(), gdk::DragAction::COPY);
    {
        let st = state.clone();
        drop_target.connect_drop(move |_, value, _, _| {
            if let Ok(file_list) = value.get::<gdk::FileList>() {
                let mut local_paths = Vec::new();
                let mut non_local = 0usize;
                for f in file_list.files() {
                    if let Some(path) = f.path() {
                        local_paths.push(path);
                    } else {
                        non_local += 1;
                    }
                }
                let (rt_c, tx_c) = {
                    let g = st.borrow();
                    (g.rt.clone(), g.ui_tx.clone())
                };
                rt_c.spawn_blocking(move || {
                    let (files, skipped_local) = expand_paths_to_queued_files(local_paths);
                    let _ = tx_c.send(UiEvent::FilesQueued {
                        files,
                        skipped_non_local: non_local + skipped_local,
                        source_label: "drop",
                    });
                });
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
        .use_markup(false)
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
            let (rt_c, tx_c) = {
                let mut g = st.borrow_mut();
                g.conflict_policy = pol;
                (g.rt.clone(), g.ui_tx.clone())
            };
            let snapshot = {
                let mut g = s.borrow_mut();
                g.conflict_policy = pol;
                g.clone()
            };
            persist_settings_async(&rt_c, snapshot, tx_c);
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
        let st = state.clone();
        let s = settings.clone();
        let ov = toast_overlay.clone();
        auto_accept_row.connect_active_notify(move |row| {
            let active = row.is_active();
            let (rt_c, tx_c) = {
                let g = st.borrow();
                (g.rt.clone(), g.ui_tx.clone())
            };
            let snapshot = {
                let mut g = s.borrow_mut();
                g.auto_accept_all = active;
                g.clone()
            };
            persist_settings_async(&rt_c, snapshot, tx_c);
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
        let st = state.clone();
        let s = settings.clone();
        http_mode_row.connect_active_notify(move |row| {
            let (rt_c, tx_c) = {
                let g = st.borrow();
                (g.rt.clone(), g.ui_tx.clone())
            };
            let snapshot = {
                let mut g = s.borrow_mut();
                g.plain_http = row.is_active();
                g.clone()
            };
            persist_settings_async(&rt_c, snapshot, tx_c);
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
            .use_markup(false)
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
    rebuild_history_rows(&hist_list, &state.borrow().history, "", &rt);
    hist_root.append(&hist_list);

    hist_scroll.set_child(Some(&hist_root));
    stack.add_titled_with_icon(
        &hist_scroll,
        Some("history"),
        "History",
        "document-open-recent-symbolic",
    );

    // ---------- NETWORK TAB (populated asynchronously off UI thread) ----------
    let net_box = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
    {
        let loading_page = adw::PreferencesPage::new();
        let loading_group = adw::PreferencesGroup::builder()
            .title("Network Diagnostics")
            .build();
        loading_group.add(
            &adw::ActionRow::builder()
                .title("Collecting LAN and firewall diagnostics…")
                .subtitle("Running checks off the UI thread")
                .use_markup(false)
                .build(),
        );
        loading_page.add(&loading_group);
        net_box.append(&loading_page);
    }
    request_network_diagnostics(&state, false);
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
        let st = state.clone();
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
            let st2 = st.clone();
            let b2 = banner.clone();
            let ov2 = ov.clone();
            dialog.connect_response(None, move |_, resp| match resp {
                "open" => {
                    let rt_open = st2.borrow().rt.clone();
                    open_external_reaped(&rt_open, rel_url.clone());
                }
                "skip" => {
                    let (rt_c, tx_c) = {
                        let g = st2.borrow();
                        (g.rt.clone(), g.ui_tx.clone())
                    };
                    let snapshot = {
                        let mut g = s2.borrow_mut();
                        g.skipped_version = Some(rel_tag.clone());
                        g.clone()
                    };
                    persist_settings_async(&rt_c, snapshot, tx_c);
                    b2.set_revealed(false);
                    show_toast(&ov2, &format!("Skipped {rel_tag}"));
                }
                _ => {}
            });
            dialog.present();
        });
    }

    // ---------- SETTINGS TAB (5th tab) ----------
    let on_check_manual = {
        let f = trigger_update_check.clone();
        Rc::new(move || f(true))
    };
    let on_settings_changed = Rc::new(|_s: &Settings| {});
    let settings_page = settings_page::build_settings_page(
        &window,
        rt.clone(),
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

    // Expose callback so subsequent `connect_open` calls queue files/folders asynchronously.
    {
        let st_q = state.clone();
        let stk_q = stack.clone();
        let win_q = window.clone();
        *queue_cb_slot.borrow_mut() = Some(Rc::new(move |paths: Vec<PathBuf>, non_local: usize| {
            let (rt_c, tx_c) = {
                let g = st_q.borrow();
                (g.rt.clone(), g.ui_tx.clone())
            };
            rt_c.spawn_blocking(move || {
                let (files, skipped_local) = expand_paths_to_queued_files(paths);
                let _ = tx_c.send(UiEvent::FilesQueued {
                    files,
                    skipped_non_local: non_local + skipped_local,
                    source_label: "launcher",
                });
            });
            stk_q.set_visible_child_name("send");
            win_q.present();
        }));
    }

    // ---------- BUTTON HANDLERS ----------
    {
        let st = state.clone();
        let win = window.clone();
        choose_btn.connect_clicked(move |_| {
            let dialog = gtk4::FileDialog::builder()
                .title("Choose files to send")
                .build();
            let st2 = st.clone();
            dialog.open_multiple(Some(&win), gio::Cancellable::NONE, move |res| {
                if let Ok(model) = res {
                    let mut paths = Vec::new();
                    let mut non_local = 0usize;
                    for i in 0..model.n_items() {
                        if let Some(obj) = model.item(i)
                            && let Ok(file) = obj.downcast::<gio::File>()
                        {
                            if let Some(path) = file.path() {
                                paths.push(path);
                            } else {
                                non_local += 1;
                            }
                        }
                    }
                    let (rt_c, tx_c) = {
                        let g = st2.borrow();
                        (g.rt.clone(), g.ui_tx.clone())
                    };
                    rt_c.spawn_blocking(move || {
                        let (files, skipped_local) = expand_paths_to_queued_files(paths);
                        let _ = tx_c.send(UiEvent::FilesQueued {
                            files,
                            skipped_non_local: non_local + skipped_local,
                            source_label: "picker",
                        });
                    });
                }
            });
        });
    }

    {
        let st = state.clone();
        let win = window.clone();
        choose_folder_btn.connect_clicked(move |_| {
            let dialog = gtk4::FileDialog::builder()
                .title("Choose folder to send")
                .build();
            let st2 = st.clone();
            dialog.select_folder(Some(&win), gio::Cancellable::NONE, move |res| {
                if let Ok(file) = res {
                    let (paths, non_local) = match file.path() {
                        Some(p) => (vec![p], 0usize),
                        None => (Vec::new(), 1usize),
                    };
                    let (rt_c, tx_c) = {
                        let g = st2.borrow();
                        (g.rt.clone(), g.ui_tx.clone())
                    };
                    rt_c.spawn_blocking(move || {
                        let (files, skipped_local) = expand_paths_to_queued_files(paths);
                        let _ = tx_c.send(UiEvent::FilesQueued {
                            files,
                            skipped_non_local: non_local + skipped_local,
                            source_label: "folder picker",
                        });
                    });
                }
            });
        });
    }

    {
        let st = state.clone();
        let ov = toast_overlay.clone();
        cancel_send_btn.connect_clicked(move |btn| {
            if let Some(cancel) = st.borrow().active_send_cancel.as_ref() {
                cancel.cancel();
                btn.set_sensitive(false);
                show_toast(&ov, "Cancelling transfer (checkpoint preserved for resume)…");
            }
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
        let cb = clip_btn.clone();
        clip_btn.connect_clicked(move |_| {
            let target = te.text().to_string();
            let (rt, id_opt, peers, tx, busy) = {
                let g = st.borrow();
                (
                    g.rt.clone(),
                    g.identity.clone(),
                    g.peers.clone(),
                    g.ui_tx.clone(),
                    g.clipboard_sending,
                )
            };
            if busy {
                return;
            }
            let (ip, target_port, label, expected_fp) =
                match resolve_clipboard_target(&target, &peers) {
                    Ok(resolved) => resolved,
                    Err(msg) => {
                        show_toast(&ov, &msg);
                        return;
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
                show_toast(&ov, "Device identity is still loading; try again in a moment");
                return;
            };
            let addr = format!("{}:{target_port}", format_url_host(&ip));
            let alias = id.alias.clone();
            let Some(display) = gdk::Display::default() else {
                show_toast(&ov, "Clipboard unavailable");
                return;
            };
            st.borrow_mut().clipboard_sending = true;
            cb.set_sensitive(false);
            let st2 = st.clone();
            let cb2 = cb.clone();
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
                                    "Sent {len} bytes of clipboard text over pinned mTLS to {label2} ({addr})"
                                )
                            })
                            .map_err(|e| e.to_string());
                            let _ = tx2.send(UiEvent::ClipboardFinished { result: r });
                        });
                    }
                    _ => {
                        st2.borrow_mut().clipboard_sending = false;
                        cb2.set_sensitive(true);
                        show_toast(&ov2, "Clipboard has no text to send");
                    }
                });
        });
    }

    {
        let st = state.clone();
        let s = settings.clone();
        let sr = save_row.clone();
        let win = window.clone();
        pick_dir_btn.connect_clicked(move |_| {
            let dialog = gtk4::FileDialog::builder()
                .title("Choose save folder")
                .build();
            let st2 = st.clone();
            let s2 = s.clone();
            let sr2 = sr.clone();
            dialog.select_folder(Some(&win), gio::Cancellable::NONE, move |res| {
                if let Ok(file) = res
                    && let Some(path) = file.path()
                {
                    sr2.set_subtitle(&path.display().to_string());
                    let (rt_c, tx_c) = {
                        let mut g = st2.borrow_mut();
                        g.save_dir = path.clone();
                        (g.rt.clone(), g.ui_tx.clone())
                    };
                    let snapshot = {
                        let mut g = s2.borrow_mut();
                        g.save_dir = Some(path);
                        g.clone()
                    };
                    persist_settings_async(&rt_c, snapshot, tx_c);
                }
            });
        });
    }

    {
        let st = state.clone();
        let ov = toast_overlay.clone();
        let btn = discover_btn.clone();
        discover_btn.connect_clicked(move |_| {
            let (rt, id_opt, peer_store, pin_if, tx) = {
                let g = st.borrow();
                (
                    g.rt.clone(),
                    g.identity.clone(),
                    g.peer_store.clone(),
                    g.pinned_interface.clone(),
                    g.ui_tx.clone(),
                )
            };
            let Some(id) = id_opt else {
                show_toast(&ov, "Device identity is still loading; try again in a moment");
                return;
            };
            btn.set_sensitive(false);
            show_toast(&ov, "Scanning LAN via UDP multicast…");
            rt.spawn(async move {
                let mut temp_store = peer_store.lock().await.clone();
                let res = discover_peers_v2(
                    &id,
                    DEFAULT_PORT,
                    ProtocolType::Https,
                    pin_if.as_deref(),
                    true,
                    Duration::from_secs(3),
                    &mut temp_store,
                )
                .await;

                // Merge discovered peers back into the single shared PeerStore cleanly.
                let (peers_out, snap_res) = {
                    let mut guard = peer_store.lock().await;
                    if let Ok(found) = &res {
                        for rec in found {
                            let verified = rec.protocol == ProtocolType::Https
                                && rec.fingerprint.is_some();
                            guard.upsert_with_verification(rec.clone(), verified);
                        }
                    }
                    (guard.peers.clone(), guard.snapshot_for_save())
                };
                let mut err_msg = res.err().map(|e| e.to_string());
                match snap_res {
                    Ok(snap) => {
                        if let Err(save_err) = PeerStore::persist_snapshot(snap).await
                            && err_msg.is_none()
                        {
                            err_msg = Some(format!("Failed to save peers: {save_err}"));
                        }
                    }
                    Err(ser_err) if err_msg.is_none() => {
                        err_msg = Some(format!("Failed to serialize peers: {ser_err}"));
                    }
                    _ => {}
                }
                let _ = tx.send(UiEvent::PeersDiscovered {
                    peers: peers_out,
                    error: err_msg,
                });
            });
        });
    }

    {
        let st = state.clone();
        let ov = toast_overlay.clone();
        let te = target_entry.clone();
        let sb = send_btn.clone();
        let csb = cancel_send_btn.clone();
        let der = dir_engine_row.clone();
        let pb = send_progress.clone();
        let sl = send_stats_label.clone();
        let s_ref = settings.clone();
        send_btn.connect_clicked(move |_| {
            let target = te.text().to_string();
            if target.trim().is_empty() {
                show_toast(&ov, "Enter or select a target peer first");
                return;
            }
            let (rt, id_opt, queued, peers, pin_if, tx, sending) = {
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
            if queued.is_empty() {
                show_toast(&ov, "Choose or drop at least one file or folder");
                return;
            }
            let Some(id) = id_opt else {
                show_toast(&ov, "Device identity is still loading; try again in a moment");
                return;
            };

            let use_dir_engine = der.is_active();
            let configured_fast_port = s_ref.borrow().fast_port.unwrap_or(DEFAULT_FAST_PORT);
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
                let fallback_port = if use_dir_engine {
                    configured_fast_port
                } else {
                    DEFAULT_PORT
                };
                match parse_peer_addr(&target, fallback_port) {
                    Ok((ip, port)) => (ip.clone(), port, ProtocolType::Https, None, ip),
                    Err(e) => {
                        show_toast(&ov, &format!("Invalid target: {e}"));
                        return;
                    }
                }
            };

            if use_dir_engine && fp.is_none() {
                show_toast(
                    &ov,
                    "Resumable folder engine requires a peer with a verified SHA-256 fingerprint (discover or pin peer first)",
                );
                return;
            }

            let cancel_token = CancellationToken::new();
            {
                let mut g = st.borrow_mut();
                g.sending = true;
                g.active_send_cancel = if use_dir_engine {
                    Some(cancel_token.clone())
                } else {
                    None
                };
            }
            sb.set_sensitive(false);
            csb.set_visible(use_dir_engine);
            csb.set_sensitive(use_dir_engine);
            pb.set_fraction(0.0);
            pb.set_visible(true);
            sl.set_text("Connecting…");
            sl.set_visible(true);

            let input_paths: Vec<PathBuf> = queued.into_iter().map(|q| q.path).collect();
            let tx_prog = tx.clone();
            if use_dir_engine {
                let dest_port = if store_tmp.resolve(&target).is_some() {
                    configured_fast_port
                } else {
                    port
                };
                let addr = format!("{}:{dest_port}", format_url_host(&ip));
                let state_dir = data_dir();
                rt.spawn(async move {
                    let res = send_directory_resumable(
                        &id,
                        &addr,
                        fp.as_deref(),
                        &input_paths,
                        DirTransferOptions {
                            state_dir,
                            interface: pin_if,
                            cancel: cancel_token,
                            cancel_deletes_partials: false,
                            ..DirTransferOptions::default()
                        },
                        move |p| {
                            let _ = tx_prog.send(UiEvent::SendProgress {
                                done: p.bytes_done,
                                total: p.bytes_total_known,
                                bps: p.average_bps,
                                eta: p.eta_seconds,
                            });
                        },
                    )
                    .await;
                    let msg = match res {
                        Ok(o) => {
                            let sent_files = input_paths
                                .into_iter()
                                .map(|p| (p, o.bytes_transferred))
                                .collect();
                            Ok(SendOutcomeUi {
                                files_sent: o.files_sent as usize,
                                skipped_files: o.files_skipped as usize,
                                directories_created: o.directories_created,
                                total_bytes: o.bytes_transferred,
                                average_bps: o.end_to_end_bps,
                                label,
                                sent_files,
                                protocol_used: ProtocolType::Https,
                                via_dir_engine: true,
                            })
                        }
                        Err(e) => Err(e.to_string()),
                    };
                    let _ = tx.send(UiEvent::SendFinished { result: msg });
                });
            } else {
                rt.spawn(async move {
                    let files: Vec<PathBuf> = match tokio::task::spawn_blocking(move || {
                        let mut expanded = Vec::new();
                        for p in input_paths {
                            if p.is_dir() {
                                for (abs, _) in collect_entries(std::slice::from_ref(&p))
                                    .map_err(|e| e.to_string())?
                                {
                                    expanded.push(abs);
                                }
                            } else {
                                expanded.push(p);
                            }
                        }
                        Ok::<Vec<PathBuf>, String>(expanded)
                    })
                    .await
                    {
                        Ok(Ok(f)) => f,
                        Ok(Err(e)) => {
                            let _ = tx.send(UiEvent::SendFinished { result: Err(e) });
                            return;
                        }
                        Err(e) => {
                            let _ = tx.send(UiEvent::SendFinished {
                                result: Err(e.to_string()),
                            });
                            return;
                        }
                    };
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
                    let msg = match res {
                        Ok(o) => {
                            let sent_paths = o.sent_paths;
                            let sent_files = tokio::task::spawn_blocking(move || {
                                sent_paths
                                    .into_iter()
                                    .map(|p| {
                                        let sz =
                                            std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                                        (p, sz)
                                    })
                                    .collect::<Vec<_>>()
                            })
                            .await
                            .unwrap_or_default();
                            Ok(SendOutcomeUi {
                                files_sent: o.files_sent,
                                skipped_files: o.skipped_files,
                                directories_created: 0,
                                total_bytes: o.total_bytes,
                                average_bps: o.average_bps,
                                label,
                                sent_files,
                                protocol_used: o.protocol_used,
                                via_dir_engine: false,
                            })
                        }
                        Err(e) => Err(e.to_string()),
                    };
                    let _ = tx.send(UiEvent::SendFinished { result: msg });
                });
            }
        });
    }

    let set_receive_controls_sensitive = {
        let pd = pick_dir_btn.clone();
        let cr = conflict_row.clone();
        let aa = auto_accept_row.clone();
        let hm = http_mode_row.clone();
        Rc::new(move |editable: bool| {
            pd.set_sensitive(editable);
            cr.set_sensitive(editable);
            aa.set_sensitive(editable);
            hm.set_sensitive(editable);
            let tip = if editable {
                None
            } else {
                Some("Stop listening to change receive settings")
            };
            pd.set_tooltip_text(tip);
            cr.set_tooltip_text(tip);
            aa.set_tooltip_text(tip);
            hm.set_tooltip_text(tip);
        })
    };

    {
        let st = state.clone();
        let ov = toast_overlay.clone();
        let tb = toggle_btn.clone();
        let aa = auto_accept_row.clone();
        let hm = http_mode_row.clone();
        let set_ctrls = set_receive_controls_sensitive.clone();
        toggle_btn.connect_clicked(move |_| {
            let (rt, id_opt, peer_store, pin_if, save_dir, policy, srv_slot, tx, lstate) = {
                let g = st.borrow();
                (
                    g.rt.clone(),
                    g.identity.clone(),
                    g.peer_store.clone(),
                    g.pinned_interface.clone(),
                    g.save_dir.clone(),
                    g.conflict_policy,
                    g.server.clone(),
                    g.ui_tx.clone(),
                    g.listener_state,
                )
            };
            match lstate {
                ListenerState::Starting | ListenerState::Stopping => {}
                ListenerState::Running => {
                    st.borrow_mut().listener_state = ListenerState::Stopping;
                    tb.set_sensitive(false);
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
                }
                ListenerState::Stopped => {
                    let Some(id) = id_opt else {
                        show_toast(&ov, "Device identity is still loading; try again in a moment");
                        return;
                    };
                    st.borrow_mut().listener_state = ListenerState::Starting;
                    tb.set_sensitive(false);
                    set_ctrls(false);
                    let protocol = if hm.is_active() {
                        ProtocolType::Http
                    } else {
                        ProtocolType::Https
                    };
                    let auto_accept = aa.is_active();
                    rt.spawn(async move {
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
                            Some(peer_store),
                            Some(recv_tx),
                            Some(approval_tx),
                        )
                        .await
                        {
                            Ok(mut server) => {
                                let port = server.port;
                                let mc = server.multicast.is_some();
                                let proto = server.protocol;
                                let failure_rx = server.take_failure_rx();
                                *srv_slot.lock().await = Some(server);
                                let _ = tx.send(UiEvent::ServerState {
                                    running: true,
                                    port,
                                    protocol: proto,
                                    multicast: mc,
                                    error: None,
                                });
                                if let Some(fail_rx) = failure_rx {
                                    let tx_fail = tx.clone();
                                    let srv_fail = srv_slot.clone();
                                    tokio::spawn(async move {
                                        if let Ok(err) = fail_rx.await {
                                            if let Some(s) = srv_fail.lock().await.take() {
                                                s.stop().await;
                                            }
                                            let _ = tx_fail.send(UiEvent::ServerState {
                                                running: false,
                                                port,
                                                protocol: proto,
                                                multicast: false,
                                                error: Some(err),
                                            });
                                        }
                                    });
                                }
                                let tx_approve = tx.clone();
                                tokio::spawn(async move {
                                    while let Some(prompt) = approval_rx.recv().await {
                                        if tx_approve
                                            .send(UiEvent::IncomingTransfer(prompt))
                                            .is_err()
                                        {
                                            break;
                                        }
                                    }
                                });
                                while let Some(f) = recv_rx.recv().await {
                                    let _ = tx.send(UiEvent::FileReceived {
                                        sender_alias: f.sender_alias,
                                        file_name: f.file_name,
                                        path: f.path,
                                        bytes: f.bytes,
                                        average_bps: f.average_bps,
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
            }
        });
    }

    {
        let st = state.clone();
        let hl = hist_list.clone();
        let rt_h = rt.clone();
        search_entry.connect_search_changed(move |entry| {
            let q = entry.text().to_string();
            rebuild_history_rows(&hl, &st.borrow().history, &q, &rt_h);
        });
    }

    {
        let st = state.clone();
        let hl = hist_list.clone();
        let se = search_entry.clone();
        let ov = toast_overlay.clone();
        let rt_h = rt.clone();
        clear_hist_btn.connect_clicked(move |_| {
            let (rt_c, tx_c) = {
                let mut guard = st.borrow_mut();
                guard.history.clear();
                let rt_c = guard.rt.clone();
                let tx_c = guard.ui_tx.clone();
                persist_history_async(&rt_c, &guard.history, tx_c.clone());
                rebuild_history_rows(&hl, &guard.history, "", &rt_h);
                (rt_c, tx_c)
            };
            let _ = (rt_c, tx_c);
            se.set_text("");
            show_toast(&ov, "History cleared");
        });
    }

    // ---------- EVENT PUMP (80 ms GLib loop, cleanly removed on window close) ----------
    let st_pump = state.clone();
    let app_pump = app.clone();
    let win_pump = window.clone();
    let ov_pump = toast_overlay.clone();
    let pl_pump = peers_list.clone();
    let fl_pump = files_list.clone();
    let te_pump = target_entry.clone();
    let db_pump = discover_btn.clone();
    let sb_pump = send_btn.clone();
    let csb_pump = cancel_send_btn.clone();
    let cb_pump = clip_btn.clone();
    let pb_pump = send_progress.clone();
    let sl_pump = send_stats_label.clone();
    let tb_pump = toggle_btn.clone();
    let rd_pump = recv_dot.clone();
    let rp_pump = recv_status_pill.clone();
    let rl_pump = recent_list.clone();
    let hl_pump = hist_list.clone();
    let se_pump = search_entry.clone();
    let net_pump = net_box.clone();
    let settings_pump = settings.clone();
    let set_ctrls_pump = set_receive_controls_sensitive.clone();
    let received_any = Rc::new(RefCell::new(false));
    let last_diag_report: Rc<RefCell<Option<DiagnosticsReport>>> = Rc::new(RefCell::new(None));
    let pump_source_id: Rc<RefCell<Option<glib::SourceId>>> = Rc::new(RefCell::new(None));
    let shutdown_done = Rc::new(Cell::new(false));

    let pump_id_inner = pump_source_id.clone();
    let shutdown_done_pump = shutdown_done.clone();
    let source_id = glib::timeout_add_local(Duration::from_millis(80), move || {
        while let Ok(evt) = ui_rx.try_recv() {
            match evt {
                UiEvent::BootstrapReady {
                    identity,
                    peers,
                    peers_error,
                    history,
                    history_error,
                } => {
                    let rt_h = {
                        let mut g = st_pump.borrow_mut();
                        match identity {
                            Ok(id) => g.identity = Some(id),
                            Err(err) => {
                                show_toast(&ov_pump, &format!("Device identity error: {err}"));
                            }
                        }
                        g.peers = peers;
                        g.history = history;
                        g.rt.clone()
                    };
                    rebuild_peer_rows(&pl_pump, &st_pump.borrow().peers, &te_pump, &ov_pump);
                    rebuild_history_rows(
                        &hl_pump,
                        &st_pump.borrow().history,
                        &se_pump.text(),
                        &rt_h,
                    );
                    if let Some(report) = last_diag_report.borrow().as_ref() {
                        render_network_page(
                            &net_pump,
                            report,
                            &st_pump,
                            &settings_pump,
                            &ov_pump,
                        );
                    }
                    if let Some(err) = peers_error {
                        show_toast(&ov_pump, &err);
                    }
                    if let Some(err) = history_error {
                        show_toast(&ov_pump, &err);
                    }
                }
                UiEvent::DiagnosticsReady { report, notify } => {
                    render_network_page(&net_pump, &report, &st_pump, &settings_pump, &ov_pump);
                    *last_diag_report.borrow_mut() = Some(report);
                    if notify {
                        show_toast(&ov_pump, "Diagnostics refreshed");
                    }
                }
                UiEvent::FilesQueued {
                    files,
                    skipped_non_local,
                    source_label,
                } => {
                    let mut added = 0usize;
                    {
                        let mut g = st_pump.borrow_mut();
                        for item in files {
                            if !g.selected_files.iter().any(|e| e.path == item.path) {
                                g.selected_files.push(item);
                                added += 1;
                            }
                        }
                        rebuild_selected_files(&fl_pump, &g.selected_files);
                    }
                    if added > 0 && skipped_non_local > 0 {
                        show_toast(
                            &ov_pump,
                            &format!(
                                "Added {added} file(s) from {source_label} ({skipped_non_local} non-local or unreadable item(s) skipped)"
                            ),
                        );
                    } else if added > 0 {
                        show_toast(&ov_pump, &format!("Added {added} file(s)"));
                    } else if skipped_non_local > 0 {
                        show_toast(
                            &ov_pump,
                            &format!(
                                "Skipped {skipped_non_local} non-local or unreadable item(s)"
                            ),
                        );
                    }
                }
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
                    csb_pump.set_visible(false);
                    csb_pump.set_sensitive(false);
                    {
                        let mut g = st_pump.borrow_mut();
                        g.sending = false;
                        g.active_send_cancel = None;
                    }
                    match result {
                        Ok(out) => {
                            pb_pump.set_fraction(1.0);
                            if out.files_sent == 0 && out.directories_created == 0 {
                                let msg = if out.skipped_files > 0 {
                                    format!(
                                        "Skipped {} identical file(s) (0 bytes sent)",
                                        out.skipped_files
                                    )
                                } else {
                                    "No files sent (declined or empty)".to_string()
                                };
                                sl_pump.set_text(&msg);
                                show_toast(&ov_pump, &msg);
                            } else {
                                let proto_note = if out.via_dir_engine {
                                    " via mTLS dir-engine"
                                } else if out.protocol_used == ProtocolType::Http {
                                    " via unencrypted HTTP (no TLS pinning)"
                                } else {
                                    " via HTTPS"
                                };
                                let dir_note = if out.directories_created > 0 {
                                    format!(", {} dir(s)", out.directories_created)
                                } else {
                                    String::new()
                                };
                                let skip_note = if out.skipped_files > 0 {
                                    format!(" ({} skipped identical)", out.skipped_files)
                                } else {
                                    String::new()
                                };
                                let msg = format!(
                                    "Sent {} file(s) ({}{dir_note}) to {}{proto_note} at {}{skip_note}",
                                    out.files_sent,
                                    format_bytes_mb(out.total_bytes),
                                    out.label,
                                    format_speed_mbps(out.average_bps),
                                );
                                sl_pump.set_text(&msg);
                                show_toast(&ov_pump, &msg);
                                if settings_pump.borrow().desktop_notifications {
                                    send_desktop_notification(&app_pump, "SFF — Sent", &msg);
                                }

                                let mut guard = st_pump.borrow_mut();
                                for (p, sz) in out.sent_files {
                                    let fname = p
                                        .file_name()
                                        .map(|n| n.to_string_lossy().into_owned())
                                        .unwrap_or_default();
                                    guard.history.push(HistoryEntry {
                                        id: uuid::Uuid::new_v4().to_string(),
                                        direction: TransferDirection::Sent,
                                        peer_alias: out.label.clone(),
                                        file_name: fname,
                                        path: p,
                                        bytes: sz,
                                        average_bps: out.average_bps,
                                        blake3_hex: None,
                                        timestamp_unix: now_unix(),
                                    });
                                }
                                let rt_h = guard.rt.clone();
                                let tx_h = guard.ui_tx.clone();
                                persist_history_async(&rt_h, &guard.history, tx_h);
                                rebuild_history_rows(
                                    &hl_pump,
                                    &guard.history,
                                    &se_pump.text(),
                                    &rt_h,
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
                UiEvent::ClipboardFinished { result } => {
                    st_pump.borrow_mut().clipboard_sending = false;
                    cb_pump.set_sensitive(true);
                    match result {
                        Ok(msg) => show_toast(&ov_pump, &msg),
                        Err(err) => show_toast(&ov_pump, &format!("Clipboard send failed: {err}")),
                    }
                }
                UiEvent::ServerState {
                    running,
                    port,
                    protocol,
                    multicast,
                    error,
                } => {
                    tb_pump.set_sensitive(true);
                    let was_closing = {
                        let mut g = st_pump.borrow_mut();
                        g.listener_state = if running {
                            ListenerState::Running
                        } else {
                            ListenerState::Stopped
                        };
                        g.closing
                    };
                    set_ctrls_pump(!running);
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
                        if was_closing {
                            // Window close arrived while starting: immediately tear down server.
                            let (rt_c, srv_c, tx_c) = {
                                let mut g = st_pump.borrow_mut();
                                g.listener_state = ListenerState::Stopping;
                                (g.rt.clone(), g.server.clone(), g.ui_tx.clone())
                            };
                            rt_c.spawn(async move {
                                if let Some(s) = srv_c.lock().await.take() {
                                    s.stop().await;
                                }
                                let _ = tx_c.send(UiEvent::ShutdownComplete);
                            });
                        } else {
                            show_toast(&ov_pump, &format!("Listening on port {port}"));
                        }
                    } else {
                        rd_pump.remove_css_class("sff-dot");
                        rd_pump.add_css_class("sff-dot-idle");
                        rp_pump.set_text("stopped");
                        rp_pump.remove_css_class("sff-pill-red");
                        rp_pump.add_css_class("sff-pill");
                        tb_pump.set_label("Start Listening");
                        if let Some(err) = error {
                            show_toast(&ov_pump, &format!("Listener error: {err}"));
                        } else if !was_closing {
                            show_toast(&ov_pump, "Stopped listening");
                        }
                        if was_closing {
                            let _ = st_pump.borrow().ui_tx.send(UiEvent::ShutdownComplete);
                        }
                    }
                }
                UiEvent::IncomingTransfer(prompt) => {
                    let verify_line = if prompt.sender_verified {
                        let short_fp = truncate_chars(
                            prompt.sender_fingerprint.as_deref().unwrap_or(""),
                            16,
                        );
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
                    sender_alias,
                    file_name,
                    path,
                    bytes,
                    average_bps,
                    blake3_hex,
                } => {
                    if !*received_any.borrow() {
                        clear_listbox(&rl_pump);
                        *received_any.borrow_mut() = true;
                    }
                    let row = adw::ActionRow::builder()
                        .title(&file_name)
                        .subtitle(format!(
                            "{sender_alias} · {} · blake3:{}",
                            format_bytes_mb(bytes),
                            truncate_chars(&blake3_hex, 12)
                        ))
                        .use_markup(false)
                        .build();
                    row.add_suffix(&make_pill("saved", true));
                    rl_pump.prepend(&row);

                    let msg = format!(
                        "Received {file_name} ({}) from {sender_alias}",
                        format_bytes_mb(bytes)
                    );
                    show_toast(&ov_pump, &msg);
                    if settings_pump.borrow().desktop_notifications {
                        send_desktop_notification(&app_pump, "SFF — Received", &msg);
                    }

                    let mut guard = st_pump.borrow_mut();
                    guard.history.push(HistoryEntry {
                        id: uuid::Uuid::new_v4().to_string(),
                        direction: TransferDirection::Received,
                        peer_alias: sender_alias,
                        file_name,
                        path,
                        bytes,
                        average_bps,
                        blake3_hex: Some(blake3_hex),
                        timestamp_unix: now_unix(),
                    });
                    let rt_h = guard.rt.clone();
                    let tx_h = guard.ui_tx.clone();
                    persist_history_async(&rt_h, &guard.history, tx_h);
                    rebuild_history_rows(&hl_pump, &guard.history, &se_pump.text(), &rt_h);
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
                UiEvent::Toast { message } => {
                    show_toast(&ov_pump, &message);
                }
                UiEvent::ShutdownComplete => {
                    shutdown_done_pump.set(true);
                    pump_id_inner.borrow_mut().take();
                    win_pump.destroy();
                    return glib::ControlFlow::Break;
                }
            }
        }
        glib::ControlFlow::Continue
    });
    *pump_source_id.borrow_mut() = Some(source_id);

    // Non-blocking startup update check (24h cooldown enforced in updater).
    if settings.borrow().auto_check_updates {
        trigger_update_check(false);
    }

    // Gracefully stop listener without blocking the GTK main thread and remove timer SourceId.
    let st_close = state.clone();
    let pump_id_close = pump_source_id.clone();
    let shutdown_done_close = shutdown_done.clone();
    let queue_cb_close = queue_cb_slot.clone();
    window.connect_close_request(move |win| {
        *queue_cb_close.borrow_mut() = None;
        if shutdown_done_close.get() {
            if let Some(id) = pump_id_close.borrow_mut().take() {
                id.remove();
            }
            return glib::Propagation::Proceed;
        }
        let action = {
            let mut g = st_close.borrow_mut();
            g.closing = true;
            if let Some(cancel) = g.active_send_cancel.take() {
                cancel.cancel();
            }
            match g.listener_state {
                ListenerState::Stopped => None,
                ListenerState::Starting => Some((None, g.ui_tx.clone())),
                ListenerState::Running | ListenerState::Stopping => {
                    g.listener_state = ListenerState::Stopping;
                    Some((Some((g.rt.clone(), g.server.clone())), g.ui_tx.clone()))
                }
            }
        };
        match action {
            None => {
                if let Some(id) = pump_id_close.borrow_mut().take() {
                    id.remove();
                }
                glib::Propagation::Proceed
            }
            Some((Some((rt_c, srv_c)), tx_c)) => {
                win.set_visible(false);
                rt_c.spawn(async move {
                    if let Some(s) = srv_c.lock().await.take() {
                        s.stop().await;
                    }
                    let _ = tx_c.send(UiEvent::ShutdownComplete);
                });
                glib::Propagation::Stop
            }
            Some((None, _)) => {
                // Listener is mid-startup; `ServerState` handler will tear it down once ready.
                win.set_visible(false);
                glib::Propagation::Stop
            }
        }
    });

    window.present();

    maybe_capture_screenshots(window.clone(), stack.clone());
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
                build_ui(app, Vec::new(), 0, s.clone(), lh.clone(), &q);
            }
        });
    }

    {
        let s = settings.clone();
        let lh = log_handle.clone();
        let q = queue_cb_slot.clone();
        app.connect_open(move |app, files, _| {
            let mut paths = Vec::new();
            let mut non_local = 0usize;
            for f in files {
                if let Some(p) = f.path() {
                    paths.push(p);
                } else {
                    non_local += 1;
                }
            }
            if let Some(cb) = q.borrow().as_ref() {
                cb(paths, non_local);
            } else {
                build_ui(app, paths, non_local, s.clone(), lh.clone(), &q);
            }
        });
    }

    app.run()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_chars_handles_multibyte_utf8_without_panicking() {
        assert_eq!(truncate_chars("éééééééééééé", 10), "éééééééééé");
        assert_eq!(truncate_chars("🚀🔥✨", 2), "🚀🔥");
        assert_eq!(truncate_chars("abcdef", 12), "abcdef");
    }

    #[test]
    fn clipboard_target_preserves_explicit_port_ipv6_scope_and_stored_fingerprint() {
        let peers = vec![PeerRecord {
            alias: "Minisforum".into(),
            fingerprint: Some("0123456789ABCDEF".into()),
            ip: "192.168.0.50".into(),
            port: 53317,
            protocol: ProtocolType::Https,
            device_model: None,
            pinned: true,
            trusted: true,
            auto_accept: true,
            save_dir: None,
            last_seen_unix: 0,
        }];

        // Explicit port on known IP preserves explicit port AND inherits stored fingerprint.
        let (ip, port, label, fp) = resolve_clipboard_target("192.168.0.50:54319", &peers).unwrap();
        assert_eq!(ip, "192.168.0.50");
        assert_eq!(port, 54319);
        assert_eq!(label, "Minisforum");
        assert_eq!(fp.as_deref(), Some("0123456789ABCDEF"));

        // Scoped IPv6 with explicit port preserves both host and port.
        let (ip6, port6, _, fp6) =
            resolve_clipboard_target("[fe80::1%eth0]:54321", &peers).unwrap();
        assert_eq!(ip6, "fe80::1%eth0");
        assert_eq!(port6, 54321);
        assert!(fp6.is_none());

        // Alias lookup uses DEFAULT_FAST_PORT.
        let (ip_a, port_a, label_a, fp_a) = resolve_clipboard_target("Minisforum", &peers).unwrap();
        assert_eq!(ip_a, "192.168.0.50");
        assert_eq!(port_a, DEFAULT_FAST_PORT);
        assert_eq!(label_a, "Minisforum");
        assert_eq!(fp_a.as_deref(), Some("0123456789ABCDEF"));

        // Empty target rejected.
        assert!(resolve_clipboard_target("   ", &peers).is_err());
    }

    #[test]
    fn issue_28_interface_selector_handles_disconnect_reconnect_manual_and_auto() {
        let active_ifaces = vec![
            NetInterfaceInfo {
                name: "wlp194s0".into(),
                ipv4: vec!["192.168.0.41".into()],
                ipv6: vec![],
                is_virtual_bridge: false,
            },
            NetInterfaceInfo {
                name: "enp3s0".into(),
                ipv4: vec!["192.168.0.42".into()],
                ipv6: vec![],
                is_virtual_bridge: false,
            },
        ];

        // 1. Automatic selection (None) selects index 0 ("Auto (filter bridges)").
        let (opts_auto, idx_auto, unavail_auto) = build_interface_options(&active_ifaces, None);
        assert_eq!(idx_auto, 0);
        assert!(!unavail_auto);
        assert_eq!(opts_auto[0].value, None);
        assert_eq!(opts_auto[0].label, "Auto (filter bridges)");

        // 2. Manual selection of an active interface selects that exact interface.
        let (opts_man, idx_man, unavail_man) =
            build_interface_options(&active_ifaces, Some("enp3s0"));
        assert_eq!(idx_man, 2);
        assert!(!unavail_man);
        assert_eq!(opts_man[idx_man as usize].value.as_deref(), Some("enp3s0"));
        assert_eq!(opts_man[idx_man as usize].label, "enp3s0");

        // 3. Disconnected pinned interface stays visibly selected as unavailable (NOT Auto).
        let after_disconnect = vec![active_ifaces[0].clone()];
        let (opts_disc, idx_disc, unavail_disc) =
            build_interface_options(&after_disconnect, Some("enp3s0"));
        assert_ne!(idx_disc, 0, "disconnected pin must never revert visually to Auto");
        assert!(unavail_disc);
        let chosen = &opts_disc[idx_disc as usize];
        assert_eq!(chosen.value.as_deref(), Some("enp3s0"));
        assert_eq!(chosen.label, "enp3s0 (unavailable)");
        assert!(chosen.unavailable);
        assert!(interface_selection_subtitle(chosen).contains("offline or unavailable"));

        // 4. Reconnection restores the normal active selection with no duplicate entry.
        let (opts_reconn, idx_reconn, unavail_reconn) =
            build_interface_options(&active_ifaces, Some("enp3s0"));
        assert_eq!(idx_reconn, 2);
        assert!(!unavail_reconn);
        assert_eq!(
            opts_reconn
                .iter()
                .filter(|o| o.value.as_deref() == Some("enp3s0"))
                .count(),
            1
        );
        assert_eq!(opts_reconn[idx_reconn as usize].label, "enp3s0");
    }
}
