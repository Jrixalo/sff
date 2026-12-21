# Changelog

All notable changes to **Somewhat Fucking Fast (SFF)** are documented here. Versions map one-to-one to the project milestones in git history.

## [0.8.0] — 2026-12-22 *(Resumable Directory Engine, Performance & Hardening)*
- **Segmented resumable directory transfers:** Bounded-memory streaming manifest walker with empty-directory/relative-path preservation, 10,000-entry / 4 MiB segment caps, peer-bound sender/receiver checkpoints, O(1) append-only segment journals, mid-file offset resume across drops and restarts, and verified completed/identical-file skipping — all backward compatible with the `f4fb127` Phase 2 wire protocol.
- **Phase 3 performance engineering:** Pipelined small-file batching, bounded multi-worker streams with adaptive concurrency (1–8 workers, 32 MiB in-flight cap), inline single-pass BLAKE3/SHA-256 hashing, buffered persistent journals, `--workers` control, and `TransferTelemetry` summaries (loopback mTLS: 4×64 MiB at ~2,415 MiB/s, 2,000 small files at ~38,970 files/s vs. the `f4fb127` baseline).
- **Hardening:** Explicit `DirCapabilities` negotiation (`DirSessionAck`, missing = unsupported, non-downgrade on rejection) and kernel-enforced directory-relative `SafeDirFd` (`openat`/`mkdirat`/`fstatat`/`renameat`/`unlinkat` with `O_NOFOLLOW`) blocking ancestor symlink substitution across every write path.
- **Packaging/Flathub:** Off-screen GUI screenshots (`assets/screenshots/`) wired into AppStream `<screenshots>` metadata; `appstreamcli validate --pedantic` clean. Tests at **283/283 passing** with zero Clippy warnings.
- Fixes the remaining Phase 1/2/3 tracked defects (`#1`–`#28` except `#26` release-validation tail) including `#6` (`GLib-GIO-CRITICAL` on file args, verified closed on Flow Z13).

## [0.7.0] — 2026-12-20 *(Updates, Universal Installer, Settings & Privacy-Safe Diagnostics)*
- **Updates (`updater.rs`, `sff update`, GUI banner):** Checks GitHub Releases once every 24 hours (with `404` handled cleanly, `Skip Version`, and disable toggle), verifies downloads strictly against `SHA256SUMS.txt` using `ring` + `webpki-roots` TLS (no `aws-lc-sys` / `cmake`), atomically replaces `~/.local/bin/sff`, and shows package-manager guidance for RPM, `pacman`, Flatpak, and AppImage.
- **Universal Installer & DE Detection (`env_detect.rs`, `install.sh`, `sff install-desktop`):** Auto-detects Fedora (including `/run/ostree-booted` Atomic/immutable), CachyOS/Arch, GNOME, KDE Plasma, COSMIC, headless sessions, and file managers (`nautilus`, `dolphin`, `cosmic-files`). Honors `XDG_DATA_HOME` / `XDG_CONFIG_HOME`, prefers SHA-256-verified prebuilt `--cli-only` release tarballs with source fallback, writes `install.json`, adds `StartupWMClass=io.github.jrixalo.sff`, and enables `HANDLES_OPEN` / `connect_open` so `sff-gui file1 file2` pre-loads the Send queue.
- **Settings, System Info, Logging & Bug Reports (`settings.rs`, `logging.rs`, `sysinfo.rs`, `bug_report.rs`, 5th `Settings` tab):** Persistent `~/.config/sff/settings.json`; rotated `WARN`/`ERROR`-only logger stripping user files, paths, `.sff.part` names, PINs, and (by default) LAN IPs and peer aliases; scrubbed existing `protocol.rs` warn/error calls; added `sff sysinfo`, `sff logs`, and `sff bug-report`; added a redacted Markdown bug report preview with Copy, Save `.md`, and Open GitHub Issue.
- Added cross-distro `install.sh` for Fedora (`dnf`) and CachyOS / Arch (`pacman`) with `--cli-only`, `--prefix`, `--enable-service`, `--skip-deps`, and `--uninstall`.
- Added native Arch / CachyOS `packaging/PKGBUILD`.
- Tests expanded to **`33/33` passing** with zero Clippy warnings (`--no-deps -D warnings`).

## [0.6.0] — 2026-12-20 *(Milestone 5 — CI & Packaging)*
- Added GitHub Actions CI (`.github/workflows/ci.yml`) running `clippy --no-deps -D warnings`, tests, and release builds on Ubuntu 24.04.
- Added GitHub Actions release pipeline (`.github/workflows/release.yml`) for static musl `sff` CLI (`x86_64`, `aarch64`), Fedora RPM, AppImage, Flatpak bundle (GNOME 50), and `SHA256SUMS.txt`.
- Added `packaging/io.github.jrixalo.sff.yml`, `packaging/sff.spec`, `packaging/build-appimage.sh`, and `packaging/io.github.jrixalo.sff.metainfo.xml`.
- Resolved all clippy warnings in `sff-core` and `sff-gui`, including missing `.await` on integration-test temp-directory cleanup.

## [0.5.0] — 2026-12-20 *(Milestone 4 — `sff-v1` Fast Mode & OS Polish)*
- Added optional `sff-v1` engine (`crates/sff-core/src/fast_mode.rs`): 4-stream parallel chunk transfers with `BLAKE3` verification, recursive batched directory transfers with path-traversal protection, and instant UTF-8 text delivery.
- Added `sff text`, `sff install-desktop` (`.desktop`, SVG icon, `systemd --user` unit, Nautilus script, Dolphin KIO menu), `--fast-port`, and `--streams`.
- Added Wayland-safe **Send Clipboard** button to `sff-gui`.
- Added `crates/sff-core/tests/m4_fast_mode.rs` (3/3 passing; total `22/22`).

## [0.4.0] — 2026-12-20 *(Milestone 3 — Live GTK4 / libadwaita GUI)*
- Wired all four `sff-gui` tabs (**Send**, **Receive**, **History**, **Network**) with drag-and-drop, file chooser, multicast discovery, live `MB/s` + ETA progress, listener controls, interface pinning, and copyable firewall fixes.
- Added persistent searchable transfer history (`crates/sff-core/src/history.rs`).
- Added in-app toasts and `gio::Notification` desktop alerts.

## [0.3.0] — 2026-12-20 *(Milestone 2 — Safe & Resumable Engine)*
- Applied the warm frosted-glass espresso/cream/Venetian-red theme to `sff-gui`.
- Added `.sff.part` offset-based resume (`resume.json` + TCP resume sidecar on port `53318`).
- Wired full `ConflictPolicy` (`SkipIdentical` at `prepare-upload`, `AutoRename`, `Overwrite`).
- Added mTLS-verified trusted peers with optional `auto_accept` and per-device `save_dir`, plus decimal `MB/s` and ETA telemetry.

## [0.2.0] — 2026-12-20 *(Milestone 1 — Protocol v2.2 End-to-End)*
- Added persistent self-signed RSA-2048 X.509 identity (`~/.config/sff/identity`) with uppercase SHA-256 fingerprint pinning.
- Added persistent peer store (`~/.local/share/sff/peers.json`) with IPv4/IPv6/scoped-IPv6 parsing and manual pinning.
- Wired dual-stack UDP multicast discovery (`224.0.0.167` / `ff12::fd3a:e420`), interface pinning, HTTPS-to-HTTP fallback, and browser reverse-transfer download URLs into `sff serve`, `sff share`, and `sff send`.
- Added warm frosted-glass SVG visual assets (`assets/`) and `design specs.md`.

## [0.1.0] — 2026-12-20 *(Milestone 0 — Workspace Scaffold)*
- Created clean SFF Rust workspace (`sff-core`, `sff-cli`, `sff-gui`) on top of LocalSend's Apache-2.0 `packages/core`.
- Added initial network/firewall diagnostics (`sff diag`), streaming `BLAKE3` hashing (`sff hash`), desktop files, and build tuning.
