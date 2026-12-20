use gtk4::gdk;
use gtk4::gio;
use gtk4::glib;
use gtk4::prelude::*;
use libadwaita as adw;
use libadwaita::prelude::*;
use sff_core::bug_report::{generate_bug_report, new_issue_url};
use sff_core::env_detect::detect_install_kind;
use sff_core::identity::config_dir;
use sff_core::logging::{LogHandle, clear_logs, default_log_dir, read_recent_logs};
use sff_core::settings::Settings;
use sff_core::sysinfo::collect_system_info;
use std::cell::RefCell;
use std::ffi::OsString;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::Ordering;

pub fn gui_runtime_label() -> String {
    format!(
        "GTK {}.{}.{} / libadwaita {}.{}.{}",
        gtk4::major_version(),
        gtk4::minor_version(),
        gtk4::micro_version(),
        adw::major_version(),
        adw::minor_version(),
        adw::micro_version(),
    )
}

fn copy_text(text: &str) {
    if let Some(display) = gdk::Display::default() {
        display.clipboard().set_text(text);
    }
}

fn toast(overlay: &adw::ToastOverlay, message: &str) {
    let t = adw::Toast::new(message);
    t.set_use_markup(false);
    t.set_timeout(3);
    overlay.add_toast(t);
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
    overlay: &adw::ToastOverlay,
) {
    let Some(cfg) = config_dir() else {
        toast(overlay, "Could not resolve config directory to save settings");
        return;
    };
    let (tx, rx) = tokio::sync::oneshot::channel();
    rt.spawn_blocking(move || {
        let _ = tx.send(settings.save(&cfg).map_err(|e| e.to_string()));
    });
    let ov = overlay.clone();
    glib::MainContext::default().spawn_local(async move {
        if let Ok(Err(err)) = rx.await {
            toast(&ov, &format!("Failed to save settings: {err}"));
        }
    });
}

fn present_text_dialog(
    parent: &adw::ApplicationWindow,
    rt: &Arc<tokio::runtime::Runtime>,
    title: &str,
    body: &str,
    overlay: &adw::ToastOverlay,
    allow_save_and_issue: bool,
) {
    let dialog = adw::Window::builder()
        .title(title)
        .transient_for(parent)
        .modal(true)
        .default_width(680)
        .default_height(480)
        .build();

    let header = adw::HeaderBar::new();
    let copy_btn = gtk4::Button::with_label("Copy");
    copy_btn.add_css_class("suggested-action");
    header.pack_end(&copy_btn);

    let save_btn = gtk4::Button::with_label("Save .md");
    let issue_btn = gtk4::Button::with_label("Open GitHub Issue");
    if allow_save_and_issue {
        header.pack_end(&save_btn);
        header.pack_start(&issue_btn);
    }

    let text_view = gtk4::TextView::builder()
        .editable(false)
        .monospace(true)
        .wrap_mode(gtk4::WrapMode::WordChar)
        .top_margin(12)
        .bottom_margin(12)
        .left_margin(12)
        .right_margin(12)
        .build();
    text_view.buffer().set_text(body);

    let scroll = gtk4::ScrolledWindow::builder()
        .vexpand(true)
        .hexpand(true)
        .child(&text_view)
        .build();

    let toolbar = adw::ToolbarView::new();
    toolbar.add_top_bar(&header);
    toolbar.set_content(Some(&scroll));
    dialog.set_content(Some(&toolbar));

    let body_copy = body.to_string();
    let ov_copy = overlay.clone();
    copy_btn.connect_clicked(move |_| {
        copy_text(&body_copy);
        toast(&ov_copy, "Copied to clipboard");
    });

    if allow_save_and_issue {
        let body_save = body.to_string();
        let dlg_save = dialog.clone();
        let ov_save = overlay.clone();
        let rt_save = rt.clone();
        save_btn.connect_clicked(move |_| {
            let chooser = gtk4::FileDialog::builder()
                .title("Save bug report")
                .initial_name("sff-bug-report.md")
                .build();
            let b = body_save.clone();
            let ov2 = ov_save.clone();
            let rt2 = rt_save.clone();
            chooser.save(Some(&dlg_save), gio::Cancellable::NONE, move |res| {
                if let Ok(file) = res
                    && let Some(path) = file.path()
                {
                    let (tx, rx) = tokio::sync::oneshot::channel();
                    let bytes = b.clone().into_bytes();
                    rt2.spawn_blocking(move || {
                        let _ = tx.send(
                            sff_core::integrity::write_atomic_bytes_sync(&path, &bytes)
                                .map_err(|e| e.to_string()),
                        );
                    });
                    let ov3 = ov2.clone();
                    glib::MainContext::default().spawn_local(async move {
                        match rx.await {
                            Ok(Ok(())) => toast(&ov3, "Saved bug report"),
                            Ok(Err(e)) => toast(&ov3, &format!("Save failed: {e}")),
                            Err(_) => {}
                        }
                    });
                }
            });
        });

        let issue_url = new_issue_url(&format!("Bug report (SFF {})", env!("CARGO_PKG_VERSION")));
        let rt_issue = rt.clone();
        issue_btn.connect_clicked(move |_| {
            open_external_reaped(&rt_issue, issue_url.clone());
        });
    }

    dialog.present();
}

pub struct SettingsPageHandles {
    pub widget: gtk4::Box,
}

pub fn build_settings_page(
    window: &adw::ApplicationWindow,
    rt: Arc<tokio::runtime::Runtime>,
    toast_overlay: &adw::ToastOverlay,
    settings: Rc<RefCell<Settings>>,
    log_handle: Option<LogHandle>,
    on_check_updates: Rc<dyn Fn()>,
    on_settings_changed: Rc<dyn Fn(&Settings)>,
) -> SettingsPageHandles {
    let root = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
    let page = adw::PreferencesPage::new();

    // ---------- TRANSFERS & DEFAULTS ----------
    let tx_group = adw::PreferencesGroup::builder()
        .title("Transfers and Defaults")
        .description("Persisted to ~/.config/sff/settings.json")
        .build();

    let notif_row = adw::SwitchRow::builder()
        .title("Desktop notifications")
        .subtitle("Notify when transfers finish")
        .active(settings.borrow().desktop_notifications)
        .build();
    {
        let s = settings.clone();
        let cb = on_settings_changed.clone();
        let rt_c = rt.clone();
        let ov = toast_overlay.clone();
        notif_row.connect_active_notify(move |row| {
            let snapshot = {
                let mut g = s.borrow_mut();
                g.desktop_notifications = row.is_active();
                cb(&g);
                g.clone()
            };
            persist_settings_async(&rt_c, snapshot, &ov);
        });
    }
    tx_group.add(&notif_row);
    page.add(&tx_group);

    // ---------- UPDATES (Idea 1) ----------
    let upd_group = adw::PreferencesGroup::builder()
        .title("Updates")
        .description("Checks GitHub Releases for new published versions")
        .build();

    let kind = detect_install_kind();
    let ver_row = adw::ActionRow::builder()
        .title(format!("SFF {}", env!("CARGO_PKG_VERSION")))
        .subtitle(format!("Install kind: {}", kind.as_str()))
        .use_markup(false)
        .build();
    let check_btn = gtk4::Button::with_label("Check Now");
    check_btn.add_css_class("sff-soft-btn");
    check_btn.set_valign(gtk4::Align::Center);
    {
        let cb = on_check_updates.clone();
        check_btn.connect_clicked(move |_| cb());
    }
    ver_row.add_suffix(&check_btn);
    upd_group.add(&ver_row);

    let auto_upd_row = adw::SwitchRow::builder()
        .title("Check for updates automatically")
        .subtitle("Once every 24 hours on launch")
        .active(settings.borrow().auto_check_updates)
        .build();
    {
        let s = settings.clone();
        let rt_c = rt.clone();
        let ov = toast_overlay.clone();
        auto_upd_row.connect_active_notify(move |row| {
            let snapshot = {
                let mut g = s.borrow_mut();
                g.auto_check_updates = row.is_active();
                g.clone()
            };
            persist_settings_async(&rt_c, snapshot, &ov);
        });
    }
    upd_group.add(&auto_upd_row);

    if let Some(skipped) = settings.borrow().skipped_version.clone() {
        let skip_row = adw::ActionRow::builder()
            .title("Skipped version")
            .subtitle(skipped)
            .use_markup(false)
            .build();
        let clear_skip_btn = gtk4::Button::with_label("Reset");
        clear_skip_btn.add_css_class("sff-soft-btn");
        clear_skip_btn.set_valign(gtk4::Align::Center);
        let s = settings.clone();
        let ov = toast_overlay.clone();
        let sr = skip_row.clone();
        let rt_c = rt.clone();
        clear_skip_btn.connect_clicked(move |_| {
            let snapshot = {
                let mut g = s.borrow_mut();
                g.skipped_version = None;
                g.clone()
            };
            persist_settings_async(&rt_c, snapshot, &ov);
            sr.set_subtitle("none");
            toast(&ov, "Skipped version cleared");
        });
        skip_row.add_suffix(&clear_skip_btn);
        upd_group.add(&skip_row);
    }
    page.add(&upd_group);

    // ---------- SYSTEM INFORMATION (Idea 3) ----------
    let sys_group = adw::PreferencesGroup::builder()
        .title("System Information")
        .description("Hardware, OS, desktop environment, and firewall summary")
        .build();

    let gui_rt = gui_runtime_label();
    let loading_row = adw::ActionRow::builder()
        .title("Collecting system information…")
        .subtitle("Running diagnostics off the UI thread")
        .use_markup(false)
        .build();
    sys_group.add(&loading_row);
    {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let grt = gui_rt.clone();
        let redact = settings.borrow().redact_network_details;
        rt.spawn_blocking(move || {
            let _ = tx.send(collect_system_info(Some(grt), redact));
        });
        let sys_grp = sys_group.clone();
        let placeholder = loading_row.clone();
        let grt_ui = gui_rt.clone();
        let s_copy = settings.clone();
        let ov_copy = toast_overlay.clone();
        let rt_copy = rt.clone();
        glib::MainContext::default().spawn_local(async move {
            let Ok(sys) = rx.await else {
                return;
            };
            sys_grp.remove(&placeholder);
            let rows = [
                (
                    "Operating System",
                    format!("{} (kernel {})", sys.distro.pretty_name, sys.kernel),
                ),
                (
                    "Desktop / Session",
                    format!("{} ({})", sys.desktop_env.as_str(), sys.session_type),
                ),
                (
                    "File Managers",
                    if sys.file_managers.is_empty() {
                        "none detected".to_string()
                    } else {
                        sys.file_managers.join(", ")
                    },
                ),
                ("CPU", format!("{} ({} threads)", sys.cpu_model, sys.cpu_threads)),
                ("Memory", format!("{} MiB", sys.memory_total_mib)),
                ("GUI Runtime", grt_ui.clone()),
                ("Firewall", sys.firewall_summary()),
            ];
            for (title, val) in rows {
                let r = adw::ActionRow::builder()
                    .title(title)
                    .subtitle(val)
                    .use_markup(false)
                    .build();
                sys_grp.add(&r);
            }

            let copy_sys_row = adw::ActionRow::builder()
                .title("Copy system summary")
                .subtitle("Plain-text snapshot without user files")
                .use_markup(false)
                .build();
            let copy_sys_btn = gtk4::Button::with_label("Copy");
            copy_sys_btn.add_css_class("sff-soft-btn");
            copy_sys_btn.set_valign(gtk4::Align::Center);
            copy_sys_btn.connect_clicked(move |btn| {
                btn.set_sensitive(false);
                let redact = s_copy.borrow().redact_network_details;
                let grt = grt_ui.clone();
                let (tx2, rx2) = tokio::sync::oneshot::channel();
                rt_copy.spawn_blocking(move || {
                    let info = collect_system_info(Some(grt), redact);
                    let _ = tx2.send(info.summary_text());
                });
                let ov = ov_copy.clone();
                let btn_done = btn.clone();
                glib::MainContext::default().spawn_local(async move {
                    btn_done.set_sensitive(true);
                    if let Ok(summary) = rx2.await {
                        copy_text(&summary);
                        toast(&ov, "Copied system info");
                    }
                });
            });
            copy_sys_row.add_suffix(&copy_sys_btn);
            sys_grp.add(&copy_sys_row);
        });
    }
    page.add(&sys_group);

    // ---------- LOGGING & BUG REPORT (Idea 3) ----------
    let log_group = adw::PreferencesGroup::builder()
        .title("Logging and Bug Reports")
        .description("Records warnings and errors only; user files, paths, and PINs are stripped")
        .build();

    let log_enabled_row = adw::SwitchRow::builder()
        .title("Automatic error logging")
        .subtitle("Bounded WARN/ERROR log rotated under XDG state dir")
        .active(settings.borrow().error_logging_enabled)
        .build();
    {
        let s = settings.clone();
        let lh = log_handle.clone();
        let rt_c = rt.clone();
        let ov = toast_overlay.clone();
        log_enabled_row.connect_active_notify(move |row| {
            let active = row.is_active();
            let snapshot = {
                let mut g = s.borrow_mut();
                g.error_logging_enabled = active;
                g.clone()
            };
            persist_settings_async(&rt_c, snapshot, &ov);
            if let Some(h) = &lh {
                h.enabled.store(active, Ordering::Relaxed);
            }
        });
    }
    log_group.add(&log_enabled_row);

    let redact_net_row = adw::SwitchRow::builder()
        .title("Redact LAN IPs and peer aliases")
        .subtitle("Keep network addresses masked in logs and bug reports")
        .active(settings.borrow().redact_network_details)
        .build();
    {
        let s = settings.clone();
        let lh = log_handle.clone();
        let rt_c = rt.clone();
        let ov = toast_overlay.clone();
        redact_net_row.connect_active_notify(move |row| {
            let active = row.is_active();
            let snapshot = {
                let mut g = s.borrow_mut();
                g.redact_network_details = active;
                g.clone()
            };
            persist_settings_async(&rt_c, snapshot, &ov);
            if let Some(h) = &lh {
                h.redact_network.store(active, Ordering::Relaxed);
            }
        });
    }
    log_group.add(&redact_net_row);

    let view_logs_row = adw::ActionRow::builder()
        .title("Diagnostic logs")
        .subtitle("Inspect or purge persisted WARN/ERROR entries")
        .use_markup(false)
        .build();
    let view_btn = gtk4::Button::with_label("View Logs");
    view_btn.add_css_class("sff-soft-btn");
    view_btn.set_valign(gtk4::Align::Center);
    let clear_btn = gtk4::Button::with_label("Clear");
    clear_btn.add_css_class("sff-soft-btn");
    clear_btn.set_valign(gtk4::Align::Center);
    {
        let win = window.clone();
        let ov = toast_overlay.clone();
        let s = settings.clone();
        let rt_c = rt.clone();
        view_btn.connect_clicked(move |btn| {
            btn.set_sensitive(false);
            let redact = s.borrow().redact_network_details;
            let (tx, rx) = tokio::sync::oneshot::channel();
            rt_c.spawn_blocking(move || {
                let body = default_log_dir()
                    .map(|d| read_recent_logs(&d, 150, redact))
                    .filter(|lines| !lines.is_empty())
                    .map(|lines| lines.join("\n"))
                    .unwrap_or_else(|| "No WARN/ERROR entries recorded.".to_string());
                let _ = tx.send(body);
            });
            let win2 = win.clone();
            let ov2 = ov.clone();
            let rt2 = rt_c.clone();
            let btn2 = btn.clone();
            glib::MainContext::default().spawn_local(async move {
                btn2.set_sensitive(true);
                if let Ok(body) = rx.await {
                    present_text_dialog(&win2, &rt2, "SFF Diagnostic Logs", &body, &ov2, false);
                }
            });
        });
    }
    {
        let ov = toast_overlay.clone();
        let rt_c = rt.clone();
        clear_btn.connect_clicked(move |btn| {
            btn.set_sensitive(false);
            let (tx, rx) = tokio::sync::oneshot::channel();
            rt_c.spawn_blocking(move || {
                let res = default_log_dir()
                    .map(|d| clear_logs(&d).map_err(|e| e.to_string()))
                    .unwrap_or(Ok(()));
                let _ = tx.send(res);
            });
            let ov2 = ov.clone();
            let btn2 = btn.clone();
            glib::MainContext::default().spawn_local(async move {
                btn2.set_sensitive(true);
                match rx.await {
                    Ok(Ok(())) => toast(&ov2, "Diagnostic logs cleared"),
                    Ok(Err(err)) => toast(&ov2, &format!("Failed to clear logs: {err}")),
                    Err(_) => {}
                }
            });
        });
    }
    view_logs_row.add_suffix(&view_btn);
    view_logs_row.add_suffix(&clear_btn);
    log_group.add(&view_logs_row);

    let bug_row = adw::ActionRow::builder()
        .title("Bug report")
        .subtitle("Preview redacted Markdown before copying or opening a GitHub issue")
        .use_markup(false)
        .build();
    let bug_btn = gtk4::Button::with_label("Generate Report");
    bug_btn.add_css_class("suggested-action");
    bug_btn.set_valign(gtk4::Align::Center);
    {
        let win = window.clone();
        let ov = toast_overlay.clone();
        let s = settings.clone();
        let grt = gui_rt;
        let rt_c = rt.clone();
        bug_btn.connect_clicked(move |btn| {
            btn.set_sensitive(false);
            let redact = s.borrow().redact_network_details;
            let grt_c = grt.clone();
            let (tx, rx) = tokio::sync::oneshot::channel();
            rt_c.spawn_blocking(move || {
                let info = collect_system_info(Some(grt_c), redact);
                let logs = default_log_dir()
                    .map(|d| read_recent_logs(&d, 80, redact))
                    .unwrap_or_default();
                let report = generate_bug_report(&info, &logs, redact);
                let _ = tx.send(report);
            });
            let win2 = win.clone();
            let ov2 = ov.clone();
            let rt2 = rt_c.clone();
            let btn2 = btn.clone();
            glib::MainContext::default().spawn_local(async move {
                btn2.set_sensitive(true);
                if let Ok(report) = rx.await {
                    present_text_dialog(
                        &win2,
                        &rt2,
                        "Redacted Bug Report Preview",
                        &report,
                        &ov2,
                        true,
                    );
                }
            });
        });
    }
    bug_row.add_suffix(&bug_btn);
    log_group.add(&bug_row);
    page.add(&log_group);

    let scroll = gtk4::ScrolledWindow::builder()
        .hscrollbar_policy(gtk4::PolicyType::Never)
        .vexpand(true)
        .child(&page)
        .build();
    root.append(&scroll);

    SettingsPageHandles { widget: root }
}
