# SFF Unified Engineering Standard v1.1

Canonical engineering baseline for **Somewhat Fucking Fast (SFF)** across its dual-machine development setup: **Flow Z13 (Fedora 45)** and **Minisforum MS-S1 MAX (CachyOS)**.

---

## 1. Repository Layout & Ownership

- **Single shared working tree:** `~/Shared/sff` hosted on Flow Z13 local NVMe (Fedora 45, SELinux `Enforcing`) and mounted on Minisforum MS-S1 MAX over SSHFS 3.7.7.
- **Zero artifacts in shared tree:** Neither host may create `target/`, `dist/`, `SFF.AppDir/`, `flatpak-build/`, or `makepkg` build directories inside `~/Shared/sff`.
- **Machine-local paths (both hosts):**
  - Cargo target cache: `$HOME/.cache/sff-target`
  - Packaging staging: `$HOME/.cache/sff-build`
  - Local release/package output: `$HOME/.cache/sff-dist`
- **Git & lockfile exclusivity:** Flow Z13 owns all Git write operations (`add`, `commit`, `rebase`, `merge`, `stash`, `checkout`, `tag`, `push`), `Cargo.lock` changes, GitHub issue management, and official release publishing. Minisforum uses Git read-only (`status`, `diff`, `log`).
- **Single-writer lock:** Only one agent edits `~/Shared/sff` at a time; the peer agent stays strictly read-only until explicit user handoff.

## 2. Crate Architecture

Preserve the 4-crate Cargo workspace (`resolver = "3"`, `Cargo.lock` v4) pending evidence-based changes:

- `packages/core` (`localsend` 0.1.0, edition `2021`): Vendored Apache-2.0 LocalSend Protocol v2.2 core. Minimize divergence from upstream; apply only essential security/protocol patches.
- `crates/sff-core` (edition `2024`): Core engine for Protocol v2.2 orchestration, mTLS RSA-2048 identity, JSON stores (`peers`, `history`, `resume`, `settings`), integrity/conflict policies, `sff-v1`, `env_detect`, `net_diag`, redacted `WARN`/`ERROR` logging, `bug_report`, and verified `updater`. No GTK dependencies.
- `crates/sff-cli` (edition `2024`): `sff` CLI and `systemd --user` receive daemon (`sff serve`).
- `crates/sff-gui` (edition `2024`): Native GTK4/libadwaita UI; offload disk/crypto/network I/O off the GTK main thread; avoid compositor-specific hacks.

## 3. Toolchains, MSRV & Host Environments

- **Release & CI baseline (Flow Z13):** `rustup` Rust `1.97.1` pinned in `rust-toolchain.toml` (`components = ["clippy", "rustfmt"]`). Portable x86_64 builds (`clang` + `mold` + `sccache`, no `-C target-cpu=native`).
- **Declared MSRV:** `rust-version = "1.97.1"` across SFF workspace crates (`crates/sff-core`, `crates/sff-cli`, `crates/sff-gui`) and `BuildRequires: rust >= 1.97.1` in `packaging/sff.spec` (dependency floor is `1.92` from `gtk4 0.11.5`; `1.97.1` matches the CI-verified release toolchain).
- **Forward-compatibility host (Minisforum / CachyOS):** System Rust `1.100.1` (non-`rustup`, ignores `rust-toolchain.toml`). Runs `--locked` clippy/tests to catch upcoming compiler lints, newer GTK4/libadwaita/glibc issues, KDE Plasma/Dolphin UX, `ufw`, and local `PKGBUILD` builds.
- **Non-`rustup` script support:** All build and install scripts must guard `rustup` commands with `command -v rustup >/dev/null 2>&1` and run cleanly on system-Rust hosts.
- **SSHFS 3.7.7 mount options (Minisforum):**
  `reconnect,ServerAliveInterval=15,ServerAliveCountMax=3,dir_cache=no,auto_cache,entry_timeout=1,attr_timeout=1,negative_timeout=0`
  *(Avoid legacy `cache=no`, which is unsupported on SSHFS 3.7.x; use `direct_io` only if stale content reads occur.)*
- **Cargo build isolation & BaoCode inheritance (project-scoped on both hosts):**
  - **Flow Z13 (Bash / COSMIC):** Project-scoped `~/.local/bin/cargo` wrapper (ahead of `~/.cargo/bin` in COSMIC, systemd user session, and BaoCode `PATH`) plus SFF-scoped `PROMPT_COMMAND` hook in `~/.bashrc`.
  - **Minisforum (Fish / KDE Plasma):** Project-scoped Cargo wrapper (ahead of `/usr/bin/cargo`, inherited by BaoCode) plus SFF-scoped Fish `PWD` hook in `~/.config/fish/conf.d/` so `CARGO_TARGET_DIR="$HOME/.cache/sff-target"` stays scoped to `~/Shared/sff` on both machines.

## 4. Dependencies & Experimental Cleanups

- All CI, packaging, and Minisforum builds pass `--locked`. Only Z13 modifies `Cargo.lock`.
- **Deferred experimental cleanups (Phase 3 — not pre-approved):**
  - Evaluating removal of unused `webrtc` feature from `sff-core`'s `localsend` dependency (`["crypto", "discovery", "http", "multicast"]`).
  - Evaluating `sha2` alignment (`0.10` vs `0.11`) without breaking `rsa 0.9` / Protocol v2.2 compatibility.
  - Both must account for Cargo workspace feature unification, lockfile updates committed on Z13 first, and full verification on both hosts before adoption.

## 5. SDKs, Self-Update Safety & Firewall Posture

- **SDK floor:** GTK4 `>= 4.14`, libadwaita `>= 1.5`, GLib/GIO, `pkg-config`, Flatpak `org.gnome.Platform//50` & `org.gnome.Sdk//50`.
- **Self-update safety (`InstallKind`):**
  - `InstallKind::DevBuild` and `InstallKind::Unknown` have `supports_self_update() == false`.
  - Debug builds (`cfg!(debug_assertions)`), binaries inside `CARGO_TARGET_DIR`, `$XDG_CACHE_HOME`/`~/.cache`, `/target/{debug,release}/`, or directories with Cargo target markers (`.rustc_info.json`, `CACHEDIR.TAG`) classify as `DevBuild`.
  - Unrecognized paths classify as `InstallKind::Unknown` (never `UserLocalBin`).
  - Only release builds under `~/.local/bin` (or matching `~/.local/share/sff/install.json` prefix) classify as `UserLocalBin`.
- **Ports & firewall posture (`53317`–`53319`):**
  - `53317/tcp` + `53317/udp`: Default Protocol v2.2 + UDP multicast (`224.0.0.167` / `ff12::fd3a:e420`).
  - `53318/tcp` (resume) & `53319/tcp` (`sff-v1`): Wrapped in mandatory mTLS + PIN/trust auth + dual-stack in Phase 1, but **remain explicitly experimental and disabled by default** (excluded from `sff.service`, `sff-gui`, and firewall hints) until all mandatory sidecar release blockers are resolved: per-IP PIN rate limiting, mTLS handshake/read timeouts, concurrent connection limits, abandoned session expiry/cleanup, and `total_bytes`/batch/text resource caps.
  - Unprivileged firewall diagnostics (`#22`): Handle `firewall-cmd --query-port` exit code `1` (`"no"`) as `Some(false)`, and report unprivileged `ufw` rule status accurately without requiring root or fabricating blocking state.

## 6. Packaging & Release Policy

- `install.sh`, `packaging/build-appimage.sh`, and `packaging/build-local-release.sh` resolve `TARGET_DIR` from `CARGO_TARGET_DIR` or Cargo metadata, never hardcoding `target/release/`, and default temp/dist paths outside `~/Shared/sff`.
- `packaging/sff.spec` pins `export CARGO_TARGET_DIR=target` in `%build`; CachyOS `makepkg` runs use `BUILDDIR="$HOME/.cache/sff-makepkg"` and `PKGDEST="$HOME/.cache/sff-dist"`.
- CachyOS-built packages are strictly for local validation and must never be published as portable release assets.
- Official release publishing (`v*` tags, `SHA256SUMS.txt`, RPM, Flatpak, AppImage, static `musl` tarballs) is owned by Flow Z13 + GitHub Actions.

## 7. Formatting Policy & Outstanding Verification Tasks

- **Formatting policy:** Every newly added or edited Rust hunk must conform to `rustfmt` (`edition = "2024"`). Pre-existing workspace formatting drift (17 files in `crates/`, 4 files in vendored `packages/core/`) is tracked separately; a dedicated authorized sweep should target SFF crates (`cargo fmt -p sff-core -p sff-cli -p sff-gui`) while leaving vendored `packages/core` untouched to minimize upstream divergence.
- **Outstanding host verification & tracked blockers:**
  - **Minisforum SSHFS cache-coherency failure:** Stale cross-host file visibility occurred during Phase 1 verification over SSHFS. Minisforum must apply and verify SSHFS 3.7.7 mount/cache options (`reconnect,ServerAliveInterval=15,ServerAliveCountMax=3,dir_cache=no,auto_cache,entry_timeout=1,attr_timeout=1,negative_timeout=0`, or `direct_io` if stale content reads recur) and confirm live cross-host cache coherency before subsequent handoffs.
  - **Minisforum KDE Plasma cold-start verification (`#6`):** Cold-start `sff-gui <file>` on KDE Plasma Wayland to confirm `#6` (`GLib-GIO-CRITICAL`) is resolved prior to closing `#6` on GitHub.
  - **Mandatory sidecar release blockers:** Per-IP PIN brute-force rate limiting, mTLS handshake and read timeouts, max concurrent connection limits, abandoned `ParallelInit` session expiry/cleanup, and configurable `total_bytes`/batch/text resource caps must be implemented and verified before sidecars (`53318`/`53319`) leave experimental status or are considered release-ready.
  - **Phase 2 GUI approval dialog timeout:** Wire a timeout and `PrepareUploadAborted` auto-dismissal on the `sff-gui` `IncomingTransferPrompt` dialog so unanswered dialogs cannot starve the single v2 upload session slot.

## 8. Phased Roadmap

- **Phase 0:** Build isolation, `AGENTS.md` + standard doc, `rustfmt`/MSRV `1.97.1` alignment, `DevBuild`/`Unknown` install classification, packaging script fixes, verified `README.md` release docs.
- **Phase 1 (Security — blocks features):** `#3`, `#4`, `#19`, `#7`, `#5`, `#8`.
- **Phase 2 (Core reliability & diagnostics):** `#13`, `#14`, `#15`, `#16`, `#9`, `#17`, `#21`, `#27`, `#22`, `#23`.
- **Phase 3 (CLI/GUI polish, experimental dep review, packaging/CI & `v0.8.0`):** `#2`, `#11`, `#12`, `#18`, `#20`, `#28`, experimental WebRTC/`sha2` review, `#1`, `#24`, `#25`, `#26`, Flatpak CI repair, 2-host LAN interop.
