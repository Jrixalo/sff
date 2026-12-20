# SFF Open Issues Baseline (`v0.7.0` / `bc17e3fd`)

Snapshot of all **28 issues** pulled from [Jrixalo/sff/issues](https://github.com/Jrixalo/sff/issues) on **2026-12-20** (audited on CachyOS / KDE Plasma Wayland at `575d685`, reconciled against `v0.7.0` / `bc17e3fd`).

> **Legend:** `Open` = still needs fixing · `Partial (v0.7.0)` = part fixed in `v0.7.0`/`bc17e3fd`, remainder still open · `Fixed in v0.7.0` = fixed locally/on `main`, ready to verify & close on GitHub.

---

## Summary Table

| Issue | Status vs `bc17e3fd` | Severity | Area | Title |
| :---: | :--- | :--- | :--- | :--- |
| [#3](https://github.com/Jrixalo/sff/issues/3) | Open | Critical (Security) | Core / CLI / GUI | Silent HTTPS/mTLS pinning downgrade to plaintext HTTP on send |
| [#4](https://github.com/Jrixalo/sff/issues/4) | Open | Critical (Security) | Core / Protocol | Spoofed fingerprints on plain HTTP bypass auto-accept and hijack trusted peers |
| [#5](https://github.com/Jrixalo/sff/issues/5) | Open | Critical (Security) | Core / CLI / GUI | `fast_mode` and `resume` TCP sidecars are unauthenticated, plaintext, and IPv4-only |
| [#8](https://github.com/Jrixalo/sff/issues/8) | Open | High (Security/Crash) | Core (`fast_mode`) | `ParallelChunk` has `u64` overflow and overlapping-chunk finalization race |
| [#19](https://github.com/Jrixalo/sff/issues/19) | Open | High (Security) | Core (`device_cert`) | `device_cert` writes `key.pem` world-readable before `chmod 0600` |
| [#7](https://github.com/Jrixalo/sff/issues/7) | Open | High (Security/UX) | GUI | `sff-gui` defaults to `auto_accept = true` for all senders with no accept/decline prompt |
| [#13](https://github.com/Jrixalo/sff/issues/13) | Open | High | Core (`peers`) | `PeerStore::resolve` and `find_mut` check `fp.len() >= 8` instead of query length |
| [#14](https://github.com/Jrixalo/sff/issues/14) | Open | High | Core (`resume`) | `send_file_resumable` reports `Ok` without waiting for server verification ack |
| [#15](https://github.com/Jrixalo/sff/issues/15) | Open | High | Core (`integrity`/`resume`) | Filename collisions, `AutoRename` TOCTOU, and concurrent resume corruption |
| [#16](https://github.com/Jrixalo/sff/issues/16) | Open | High | Core (`fast_mode`/`resume`) | 0-byte parallel send hangs, `SkipIdentical` broken, unbounded reads/sizes |
| [#27](https://github.com/Jrixalo/sff/issues/27) | Open | Medium | Core (stores) | JSON stores use fixed `*.json.tmp` without `sync_all()` and block Tokio workers |
| [#18](https://github.com/Jrixalo/sff/issues/18) | Open | Medium | GUI | `sff-gui` state, lifecycle, concurrency, and persistence races |
| [#17](https://github.com/Jrixalo/sff/issues/17) | Open | Medium | Core (`protocol`/`peers`) | Plain HTTP client drops timeout and scoped IPv6 interface names fail in `TargetUrl` |
| [#9](https://github.com/Jrixalo/sff/issues/9) | Open | Medium | Core (`protocol`) | Upload retry removes `planned_dests` early and leaks entries on aborted sessions |
| [#21](https://github.com/Jrixalo/sff/issues/21) | Open | Medium | Core (`integrity`) | `part_path_for` and `next_available_path` exceed 255-byte filename limit (`ENAMETOOLONG`) |
| [#23](https://github.com/Jrixalo/sff/issues/23) | Open | Medium | CLI (`serve`/`share`) | `sff serve` and `sff share` ignore `SIGTERM` (no graceful shutdown under `systemd`) |
| [#22](https://github.com/Jrixalo/sff/issues/22) | Open | Medium | Core (`net_diag`) | `detect_firewall` drops `firewall-cmd` exit 1 (`'no'`) and misreports disabled `ufw` |
| [#20](https://github.com/Jrixalo/sff/issues/20) | Open | Medium | CLI / GUI | Explicit port ignored in `sff text` and `sff-gui` clipboard send |
| [#12](https://github.com/Jrixalo/sff/issues/12) | Open | Medium | CLI / GUI | UTF-8 byte-slice panics on non-ASCII fingerprints and BLAKE3 hashes |
| [#11](https://github.com/Jrixalo/sff/issues/11) | Open | Medium | GUI | Unescaped Pango markup in remaining `sff-gui` `ActionRow`s and `show_toast` |
| [#2](https://github.com/Jrixalo/sff/issues/2) | Open | Low/Medium | GUI | `sff-gui` logs `Gtk-WARNING` parsing firewall fix command as Pango markup |
| [#1](https://github.com/Jrixalo/sff/issues/1) | Partial (`v0.7.0`) | Medium | Packaging / CLI / Installer | Desktop entries fail to launch `sff-gui` when `~/.local/bin` is not in session `PATH` |
| [#24](https://github.com/Jrixalo/sff/issues/24) | Partial (`v0.7.0`) | Medium | CLI / Installer | `sff install-desktop` and `install.sh` path, `--cli-only`, `sed`, and robustness bugs |
| [#25](https://github.com/Jrixalo/sff/issues/25) | Open | Medium | Packaging | Dolphin and Nautilus packaging bugs (`MimeType`, script path, trailing empty arg) |
| [#26](https://github.com/Jrixalo/sff/issues/26) | Partial (`v0.7.0`) | Enhancement | Packaging / CI | Packaging & CI gaps (AppImage libs, offline RPM, `PKGBUILD` checksum, metainfo, `release.yml`) |
| [#28](https://github.com/Jrixalo/sff/issues/28) | Partial (`v0.7.0`) | Low/Medium | CLI / Core / GUI | Misc CLI, core, and `sff-gui` UX/diagnostic defects |
| [#6](https://github.com/Jrixalo/sff/issues/6) | **Fixed in `v0.7.0`** | High | GUI | `sff-gui` exits with `GLib-GIO-CRITICAL` when passed file or URI arguments |
| [#10](https://github.com/Jrixalo/sff/issues/10) | **Fixed in `bc17e3fd`** | High | Packaging (`sff.spec`) | RPM build fails on unquoted spaces in `packaging/sff.spec` `%files` |

---

## Detailed Breakdown by Group

### 1. Security & Trust

- **#3 — Silent HTTPS/mTLS pinning downgrade to plaintext HTTP on send** (`Open`)
  - *Files:* `packages/core/src/http/client/mod.rs`, `crates/sff-core/src/protocol.rs`, `crates/sff-cli/src/main.rs`, `crates/sff-gui/src/main.rs`
  - *Fix:* Never fall back to HTTP when `expected_fingerprint.is_some()` or on TLS/cert errors; clear `peer_fp` when `chosen_proto == Http`; never downgrade stored `Https` → `Http` in `peers.json`; warn clearly in `sff-gui` when HTTP is used.
- **#4 — Spoofed fingerprints on plain HTTP bypass auto-accept and hijack trusted peers** (`Open`)
  - *Files:* `packages/core/src/http/server/mod.rs`, `crates/sff-core/src/protocol.rs`, `crates/sff-core/src/peers.rs`
  - *Fix:* Track whether a fingerprint was verified via mTLS; never pass unverified plain-HTTP/multicast fingerprints to `should_auto_accept` / `save_dir_for`; refuse to overwrite `ip`/`port`/`protocol` of trusted peers from unverified updates.
- **#5 — `fast_mode` and `resume` TCP sidecars are unauthenticated, plaintext, and IPv4-only** (`Open`)
  - *Files:* `crates/sff-core/src/fast_mode.rs`, `crates/sff-core/src/resume.rs`, `crates/sff-cli/src/main.rs`, `crates/sff-gui/src/main.rs`
  - *Fix:* Wrap both sidecars in mTLS reusing `DeviceIdentity`, enforce PIN/trust/auto-accept, derive `peer_fingerprint` from verified client cert only, bind dual-stack IPv4/IPv6, reject incompatible CLI flags explicitly, and clearly label/gate plaintext clipboard sends.
- **#19 — `device_cert` writes `key.pem` world-readable before `chmod 0600`** (`Open`)
  - *Files:* `crates/sff-core/src/device_cert.rs`
  - *Fix:* Create `identity_dir` with mode `0700`, write `key.pem` atomically via `OpenOptions::new().mode(0o600)` (temp + rename), tighten permissions on load, and validate PEM/cert+key pairing (stop at first `-----END`).
- **#7 — `sff-gui` defaults to `auto_accept = true` for all senders with no prompt** (`Open`)
  - *Files:* `crates/sff-gui/src/main.rs`
  - *Fix:* Default `auto_accept_row` to `false` and wire an interactive accept/decline dialog to `ServerEventV2::PrepareUpload`.

### 2. Core Protocol, Integrity, Resume & Persistence

- **#8 — `fast_mode` `ParallelChunk` `u64` overflow & overlapping-chunk race** (`Open`)
  - *Files:* `crates/sff-core/src/fast_mode.rs`
  - *Fix:* Use `offset.checked_add(len)` and track exact received intervals/chunk indices; reject duplicates/overlaps and finalize only once `[0, total_bytes)` is complete with no active writers.
- **#13 — `PeerStore::resolve` and `find_mut` check `fp.len() >= 8` instead of query length** (`Open`)
  - *Files:* `crates/sff-core/src/peers.rs`
  - *Fix:* Check `q_lower.len() >= 8`, reject empty queries, and reject empty hosts (`:53317`, `[]:53317`) in `parse_peer_addr`.
- **#14 — `send_file_resumable` reports `Ok` without waiting for server verification ack** (`Open`)
  - *Files:* `crates/sff-core/src/resume.rs`
  - *Fix:* Reject `ack.offset > total_bytes`, error on unexpected EOF before `total_bytes`, and wait for a final JSON verification/finalize ack from the server.
- **#15 — Filename collisions, `AutoRename` TOCTOU, and concurrent resume corruption** (`Open`)
  - *Files:* `crates/sff-core/src/integrity.rs`, `crates/sff-core/src/protocol.rs`, `crates/sff-core/src/resume.rs`
  - *Fix:* Reserve destination/part paths per batch and globally (or `create_new(true)`), lock active `part_path`s in `resume.rs`, open existing resumable files without `create(true)`, and key `ResumeStore::upsert` by `part_path` (+ `peer_fingerprint`).
- **#16 — `fast_mode`/`resume`: 0-byte parallel send hangs, `SkipIdentical` broken, unbounded reads/sizes** (`Open`)
  - *Files:* `crates/sff-core/src/fast_mode.rs`, `crates/sff-core/src/resume.rs`
  - *Fix:* Handle `total_bytes == 0`, compare `blake3_expected` before opening `.sff.part` with a skip ack, cap line lengths & `total_bytes`, reject duplicate `session_id`s with cleanup, emit sanitized `rel_path` with per-file batch acks, and abort/await child tasks on error or `stop()`.
- **#9 — Upload retry removes `planned_dests` early and leaks aborted sessions** (`Open`)
  - *Files:* `crates/sff-core/src/protocol.rs`
  - *Fix:* Use `.get().cloned()` during `FileUpload` and purge entries for `session_id` in `SessionEnd` and `PrepareUploadAborted`.
- **#17 — Plain HTTP client drops timeout and scoped IPv6 names fail in `TargetUrl`** (`Open`)
  - *Files:* `crates/sff-core/src/protocol.rs`, `crates/sff-core/src/peers.rs`
  - *Fix:* Configure `timeout` and `connect_timeout` on HTTP client; resolve interface-name scopes to numeric `u32` scope IDs.
- **#21 — `part_path_for` / `next_available_path` exceed 255-byte limit (`ENAMETOOLONG`)** (`Open`)
  - *Files:* `crates/sff-core/src/integrity.rs`
  - *Fix:* Truncate stems on UTF-8 char boundaries within 255 bytes (including suffix), use `symlink_metadata`, and reject existing directories (`EISDIR`).
- **#27 — JSON stores use fixed `*.json.tmp` without `sync_all()` and block Tokio workers** (`Open`)
  - *Files:* `crates/sff-core/src/peers.rs`, `crates/sff-core/src/history.rs`, `crates/sff-core/src/resume.rs`, `crates/sff-core/src/protocol.rs`
  - *Fix:* Use unique temp files per save, `sync_all()` before rename, and `spawn_blocking` outside async mutexes.
- **#22 — `detect_firewall` drops `firewall-cmd` exit 1 (`'no'`) and misreports disabled `ufw`** (`Open`)
  - *Files:* `crates/sff-core/src/net_diag.rs`
  - *Fix:* Map exit code `1` + stdout `"no"` to `Some(false)`, and check `ufw status` when permitted (or note unit-only state).

### 3. CLI & GUI Bugs

- **#23 — `sff serve` and `sff share` ignore `SIGTERM`** (`Open`)
  - *Files:* `crates/sff-cli/src/main.rs`
  - *Fix:* Wait on both `ctrl_c()` and Unix `SignalKind::terminate()` via `tokio::select!`.
- **#20 — Explicit port ignored in `sff text` and `sff-gui` clipboard send** (`Open`)
  - *Files:* `crates/sff-cli/src/main.rs`, `crates/sff-gui/src/main.rs`
  - *Fix:* Preserve parsed `(ip, target_port)`, handle scoped IPv6 cleanly, and disable the clipboard button while sending.
- **#12 — UTF-8 byte-slice panics on non-ASCII fingerprints and BLAKE3 hashes** (`Open`)
  - *Files:* `crates/sff-cli/src/main.rs`, `crates/sff-gui/src/main.rs`
  - *Fix:* Truncate with `.chars().take(N)` and validate hex fingerprints before storing.
- **#2 — `sff-gui` logs `Gtk-WARNING` parsing firewall fix command as Pango markup** (`Open`)
  - *Files:* `crates/sff-gui/src/main.rs` (`fw_row`)
  - *Fix:* Set `.use_markup(false)` on `fw_row` (observed on CachyOS/KDE with `ufw`).
- **#11 — Unescaped Pango markup in remaining `sff-gui` `ActionRow`s and `show_toast`** (`Open`)
  - *Files:* `crates/sff-gui/src/main.rs`
  - *Fix:* Set `toast.set_use_markup(false)` in `show_toast` and `.use_markup(false)` on `rebuild_peer_rows`, `rebuild_selected_files`, `rebuild_history_rows`, `UiEvent::FileReceived`, `populate_network_page`, and `save_row`.
- **#18 — `sff-gui` state, lifecycle, concurrency, and persistence races** (`Open`)
  - *Files:* `crates/sff-gui/src/main.rs`
  - *Fix:* Reset listener UI on `ListenerFailed`, remove timer `SourceId` on close, track starting/running state without blocking main thread on shutdown, offload diagnostics/keygen/metadata/store I/O, share one `Arc<TokioMutex<PeerStore>>`, and surface load/save errors instead of disabling persistence.
- **#28 — Misc CLI, core, and `sff-gui` UX/diagnostic defects** (`Partial` — `tracing_subscriber` init added in `v0.7.0`)
  - *Still open:* `sff diag --json` omits alias/fingerprint; `sff peers pin` ignores `--port`/`--http` on existing peers; `sff send` overwrites custom alias on IP change; `set_trust` accepts empty/short fingerprints; multicast auto-probe hardcodes `http_fallback: true`; `send_files_v2` progress/ETA skew & mutex held across callback; `local_share_urls` ignores IPv6 bind result; unreaped `xdg-open`; inert `.activatable(true)` peer rows; dead CSS selectors (`preferencesgroup description`, `searchentry`); misleading status/history reporting; stale/unapplied controls (`pinned_interface`, receive settings while listening, dropped dirs/URIs, `search_entry` on clear).
- **#6 — `sff-gui` exits with `GLib-GIO-CRITICAL` on file/URI args** (**Fixed in `v0.7.0`** — `HANDLES_OPEN` + `connect_open` added in `crates/sff-gui/src/main.rs`; verify on CachyOS/KDE & close on GitHub).

### 4. Installer, Desktop Integration, Packaging & CI

- **#1 — Desktop entries fail when `~/.local/bin` is not in session `PATH`** (`Partial` — `kbuildsycoca6` refresh added in `v0.7.0`)
  - *Still open:* Resolve and write full `Exec=<path>/sff-gui` into both `io.github.jrixalo.sff.desktop` and `sff-send.desktop` for the default `~/.local` prefix as well (both in `sff install-desktop` and `install.sh`).
- **#24 — `sff install-desktop` and `install.sh` bugs** (`Partial` — XDG dirs and `kbuildsycoca6` added in `v0.7.0`)
  - *Still open:* Resolve `ExecStart` in `sff.service` from `current_exe()`, propagate `set_permissions` errors, run `update-desktop-database`/`gtk-update-icon-cache`/`daemon-reload` in `install-desktop`, skip GUI launchers under `--cli-only`, replace unescaped `sed` with safe quoting (including `sff-send.desktop` and Nautilus script), put `--help` text in a heredoc (`curl | bash -s -- --help` unbound `BASH_SOURCE[0]`), register `EXIT` trap before `prepare_source`, and run `daemon-reload` on `--uninstall`.
- **#25 — Dolphin and Nautilus packaging bugs** (`Open`)
  - *Files:* `packaging/sff-send.desktop`, `packaging/sff.spec`, `packaging/PKGBUILD`, `packaging/nautilus-send-with-sff.sh`
  - *Fix:* Use `MimeType=all/allfiles;inode/directory;`, move Nautilus script out of `/usr/share/nautilus/scripts/`, and switch `mapfile` to `printf '%s'` to avoid trailing empty `""` arg.
- **#26 — Packaging & CI gaps** (`Partial` — AppImage PNG `.DirIcon` and `appdata.xml` added in `v0.7.0`)
  - *Still open:* Bundle GTK/libadwaita libs in AppImage (or document host deps) and detect native vs AppImage `appimagetool`; vendor crates for offline RPM builds; pin real `sha256sums` and add `prepare()` `cargo fetch --locked` in `PKGBUILD`; add `<screenshots>` to metainfo; scope `contents: write` to the `release` job and verify `appimagetool` checksum in `release.yml`.
- **#10 — RPM build fails on unquoted spaces in `packaging/sff.spec` `%files`** (**Fixed in `bc17e3fd`** — `"%{_datadir}/nautilus/scripts/Send with SFF"` quoted; ready to close on GitHub).
