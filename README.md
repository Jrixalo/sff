<p align="center">
  <img src="assets/hero-banner.svg" alt="SFF — Somewhat Fucking Fast" width="100%">
</p>

<p align="center">
  <img src="assets/badge-protocol.svg" alt="Protocol v2.2" height="28">&nbsp;
  <img src="assets/badge-stack.svg" alt="Rust + GTK4" height="28">&nbsp;
  <img src="assets/badge-tests.svg" alt="33/33 Tests Passing" height="28">&nbsp;
  <img src="assets/badge-license.svg" alt="Apache-2.0 License" height="28">
</p>

<p align="center">
  <strong>Direct, private, fast LAN file transfers crafted for Linux.</strong><br>
  Native GTK4 / libadwaita desktop app &amp; daemon built in Rust on LocalSend's Protocol v2.2 core.<br>
  Zero cloud. Zero accounts. Works across Wayland and X11.
</p>

<p align="center">
  <a href="#install"><strong>Install</strong></a> &nbsp;·&nbsp;
  <a href="#quick-start">Quick Start</a> &nbsp;·&nbsp;
  <a href="#features">Features</a> &nbsp;·&nbsp;
  <a href="#cli-reference">CLI Reference</a> &nbsp;·&nbsp;
  <a href="CHANGELOG.md">Changelog</a> &nbsp;·&nbsp;
  <a href="design%20specs.md">Design Specs</a>
</p>

---

## Install

Choose the method that fits your system. All options install both the **`sff-gui`** desktop app and the **`sff`** CLI/daemon with desktop launcher, icon, `systemd --user` service, and file-manager actions.

### Fedora, CachyOS & Arch Linux *(recommended)*

```bash
curl -fsSL https://raw.githubusercontent.com/Jrixalo/sff/main/install.sh | bash
```

Prefer to inspect or run from a clone?

```bash
git clone https://github.com/Jrixalo/sff.git && cd sff && ./install.sh
```

`install.sh` automatically detects `dnf` (Fedora, warning cleanly on immutable `/run/ostree-booted` Fedora) or `pacman` (CachyOS / Arch / EndeavourOS / Manjaro), as well as **GNOME**, **KDE Plasma**, **COSMIC**, and headless sessions. It prefers SHA-256-verified prebuilt `--cli-only` release tarballs with source fallback, installs build deps and user-space `rustup` only if needed, installs to `~/.local/bin`, writes `~/.local/share/sff/install.json`, registers XDG-compliant desktop/file-manager integration, and runs `sff diag` to check your firewall.

**Useful installer flags:** `--cli-only` (headless, no GTK4 deps) · `--from-source` · `--all-de` · `--enable-service` (start `sff serve` at login) · `--prefix <dir>` · `--skip-deps` · `--uninstall`

### Native Arch / CachyOS package (`makepkg`)

```bash
git clone https://github.com/Jrixalo/sff.git && cd sff/packaging && makepkg -si
```

### Other Linux packaging & releases

SFF ships build definitions and GitHub Actions release workflows for:

- **Static `sff` CLI** — `x86_64-unknown-linux-musl` & `aarch64-unknown-linux-musl` tarballs
- **Flatpak** — GNOME 50 runtime ([`packaging/io.github.jrixalo.sff.yml`](packaging/io.github.jrixalo.sff.yml))
- **Fedora RPM** — [`packaging/sff.spec`](packaging/sff.spec)
- **AppImage** — [`packaging/build-appimage.sh`](packaging/build-appimage.sh)

The [v0.7.0 Release](https://github.com/Jrixalo/sff/releases/tag/v0.7.0) currently publishes verified `x86_64` artifacts (`sff-x86_64-unknown-linux-musl.tar.gz`, `SFF-0.7.0-x86_64.AppImage`, `sff-0.7.0-1.fc45.x86_64.rpm`, `io.github.jrixalo.sff.flatpak`, and `SHA256SUMS.txt`). The `aarch64-unknown-linux-musl` tarball is defined in [`.github/workflows/release.yml`](.github/workflows/release.yml) and will publish automatically once the CI release workflow is repaired.

---

## Quick Start

1. **Launch SFF** from your application menu or run `sff-gui`.
2. **Allow LAN port `53317`** if prompted — open the **Network** tab in `sff-gui` (or run `sff diag`) to copy the exact command for `firewalld`, `ufw`, or `nftables`.
3. **Receive anytime:** click **Start Listening** in the app, or enable the background daemon:
   ```bash
   systemctl --user enable --now sff.service
   ```
4. **Send files or text:** drag and drop into **Send**, launch `sff-gui file1 file2` (or from **Nautilus** `Scripts → Send with SFF` / **Dolphin** `Send with SFF…`) to pre-load the Send queue, pick a nearby peer (or enter an IPv4 / `[IPv6]:port` address), or send from the terminal:
   ```bash
   sff send <peer-or-ip> ./archive.tar.zst
   sff share ./report.pdf --http     # share a browser download link — no app needed on the other device
   sff text <peer-or-ip> "hello!"    # instant UTF-8 text / clipboard snippet over sff-v1
   ```
   > **Note (Wi-Fi multicast filtering):** Some Wi-Fi routers and access points drop client-to-client LAN UDP multicast (`224.0.0.167` / `ff12::fd3a:e420`). If automatic discovery finds no peers on Wi-Fi, connect directly by IP or pin the peer once (`sff peers pin <ip> --fingerprint <SHA256>`).

---

## Transfer Pipeline

<p align="center">
  <img src="assets/architecture.svg" alt="SFF Protocol v2.2 transfer pipeline: Discover, Trust and Pin, Stage and Verify, Atomic Commit" width="100%">
</p>

---

## Features

<table>
  <tr>
    <td width="42" align="center" valign="top"><img src="assets/icons/share.svg" alt="" width="24" height="24"></td>
    <td><strong>Native Linux Desktop App (<code>sff-gui</code>)</strong><br>
    Built with GTK4 and libadwaita in a warm frosted-glass theme with no compositor-specific hacks — looks clean on GNOME, KDE Plasma, COSMIC, Hyprland, Sway, and X11. Five focused tabs: <strong>Send</strong> (drag-and-drop, CLI file-arg pre-loading, file chooser, Wayland <em>Send Clipboard</em>, discovery, live MB/s + ETA), <strong>Receive</strong> (listener toggle, save folder, conflict policy, switches), <strong>History</strong> (searchable log + open folder), <strong>Network</strong> (identity copy, interface pin, firewall check), and <strong>Settings</strong> (persistent defaults, updates, system info, logs, bug report preview).</td>
  </tr>
  <tr>
    <td width="42" align="center" valign="top"><img src="assets/icons/verify.svg" alt="" width="24" height="24"></td>
    <td><strong>Verified Updates &amp; Privacy-Safe Diagnostics</strong><br>
    Checks GitHub Releases once every 24 hours (with <em>Skip Version</em>, disable toggle, and strict <code>SHA256SUMS.txt</code> verification before replacing <code>~/.local/bin/sff</code>; guides RPM/<code>pacman</code>/Flatpak/AppImage users). Automatic logs record <strong><code>WARN</code> and <code>ERROR</code> only</strong>, stripping user files, paths, PINs, and (by default) LAN IPs and peer aliases, with a redacted Markdown bug report preview before you copy or submit.</td>
  </tr>
  <tr>
    <td width="42" align="center" valign="top"><img src="assets/icons/identity.svg" alt="" width="24" height="24"></td>
    <td><strong>Private by Default &amp; TLS Pinning</strong><br>
    Every installation generates a self-signed RSA-2048 X.509 certificate under <code>~/.config/sff/identity</code> (<code>0600</code> key permissions) and pins peers by uppercase SHA-256 fingerprint over mTLS. No accounts, telemetry, or cloud relays.</td>
  </tr>
  <tr>
    <td width="42" align="center" valign="top"><img src="assets/icons/peers.svg" alt="" width="24" height="24"></td>
    <td><strong>Trusted Devices &amp; Per-Device Folders</strong><br>
    Save remembered, pinned, and trusted peers in <code>~/.local/share/sff/peers.json</code>. Trusted peers require a verified mTLS fingerprint and can auto-accept into their own save folder. Full IPv4, IPv6, and scoped IPv6 support.</td>
  </tr>
  <tr>
    <td width="42" align="center" valign="top"><img src="assets/icons/protocol.svg" alt="" width="24" height="24"></td>
    <td><strong>LocalSend Interop + Optional <code>sff-v1</code> Fast Mode</strong><br>
    Stays wire-compatible with Protocol v2.2 (dual-stack UDP multicast on <code>224.0.0.167</code> / <code>ff12::fd3a:e420</code>, HTTP fallback, and browser reverse-transfer links). Optional <code>sff-v1</code> mode (port <code>53319</code>) adds 4-stream parallel chunk transfers, recursive directory batching, and instant text/clipboard sync.</td>
  </tr>
  <tr>
    <td width="42" align="center" valign="top"><img src="assets/icons/verify.svg" alt="" width="24" height="24"></td>
    <td><strong>Resumable, Verified &amp; Conflict-Safe</strong><br>
    Incoming files stage to <code>*.sff.part</code> with offset-based resume (<code>resume.json</code>, port <code>53318</code>), SHA-256 verification, streaming <code>BLAKE3</code> hashing, and atomic rename. Non-blocking conflict policies: <code>SkipIdentical</code> (zero re-transfer), <code>AutoRename</code>, and <code>Overwrite</code>.</td>
  </tr>
  <tr>
    <td width="42" align="center" valign="top"><img src="assets/icons/diag.svg" alt="" width="24" height="24"></td>
    <td><strong>Honest Diagnostics &amp; Telemetry</strong><br>
    Filters virtual container/VM bridges (<code>podman</code>, <code>docker</code>, <code>virbr0</code>) by default, lets you pin an interface, checks <code>firewalld</code> / <code>ufw</code> / <code>nftables</code> without root, and shows real rolling decimal <code>MB/s</code> and ETA across CLI and GUI.</td>
  </tr>
</table>

---

## CLI Reference

<details>
<summary><strong>Expand all <code>sff</code> commands and options</strong></summary>

| Command | Description |
| :--- | :--- |
| `sff diag [--json]` | Active LAN interfaces, filtered bridges, firewall status & fix commands, device alias, and fingerprint. |
| `sff id [--regenerate]` | Show or regenerate the RSA-2048 self-signed identity and SHA-256 fingerprint. |
| `sff hash <file>` | Print the streaming `BLAKE3` digest and byte size of `<file>`. |
| `sff peers list` | List remembered, pinned, and trusted peers (`PIN`, `TRUST`, `AUTO`, `dir:...`). |
| `sff peers pin <target> [--alias <name>] [--port <53317>] [--fingerprint <fp>] [--http]` | Pin an existing peer or add a manual IP[:port] entry. |
| `sff peers unpin <target>` | Remove the pin flag from a peer. |
| `sff peers trust <target> [--auto-accept] [--save-dir <dir>]` | Trust a peer with a verified SHA-256 fingerprint, with optional auto-accept and custom save directory. |
| `sff peers untrust <target>` | Revoke trust and auto-accept for a peer. |
| `sff peers discover [--port <53317>] [--interface <name>] [--timeout <3>] [--http] [--no-http-fallback]` | Run UDP multicast discovery and save responders to `peers.json`. |
| `sff resume list` | Inspect interrupted resumable `*.sff.part` transfers. |
| `sff resume clean [--delete-files]` | Prune stale resume metadata (and optionally delete partial files). |
| `sff text <target> <message> [--fast-port <53319>]` | Send an instant UTF-8 text or clipboard snippet over `sff-v1`. |
| `sff install-desktop [--all-de] [--prefix <dir>]` | Install `.desktop`, SVG icon, `systemd --user` unit, and detected file-manager actions (honors XDG dirs, no `sudo`). |
| `sff update [--check] [--yes \| -y] [--json]` | Check GitHub Releases and SHA-256 verify / replace `~/.local/bin/sff` (guides package-managed installs). |
| `sff sysinfo [--json] [--include-network]` | Show OS, kernel, desktop/session, file managers, CPU, memory, install kind, and firewall summary. |
| `sff logs [--tail <100>] [--clear] [--include-network]` | View or clear automatic `WARN`/`ERROR` logs (user files and paths stripped). |
| `sff bug-report [--output <file>] [--include-network]` | Generate a redacted Markdown bug report ready to copy or submit manually. |
| `sff serve [--port <53317>] [--interface <name>] [--save-dir <dir>] [--conflict <auto-rename\|skip-identical\|overwrite>] [--pin <pin>] [--http] [--no-multicast] [--yes \| -y] [--resume-port <port>] [--fast-port <port>]` | Run the dual-stack Protocol v2.2 receive daemon (`--fast-port` enables `sff-v1` fast receive). |
| `sff share <paths...> [--port <53317>] [--interface <name>] [--pin <pin>] [--http]` | Serve files over a browser reverse-transfer download URL (`--http` avoids self-signed warnings on trusted LANs). |
| `sff send <target> <paths...> [--port <53317>] [--interface <label>] [--pin <pin>] [--fingerprint <fp>] [--http] [--no-http-fallback] [--resume-port <port>] [--fast-port <port>] [--streams <4>]` | Send files with live `MB/s` and ETA output (`--interface` sets the telemetry label); add `--resume-port` for offset resume or `--fast-port` / `--streams` for `sff-v1`. |

</details>

---

## Building from Source

**Requirements:** Rust `>= 1.97.1` (release baseline pinned in [`rust-toolchain.toml`](rust-toolchain.toml)), `gtk4-devel` (`>= 4.14`), `libadwaita-devel` (`>= 1.5`), `glib2-devel`, and `pkg-config`.

```bash
# Run Clippy and all tests
cargo clippy -p sff-core -p sff-cli -p sff-gui --all-targets --no-deps -- -D warnings
cargo test -p sff-core -p sff-cli -p sff-gui

# Build release binaries
cargo build --release --locked -p sff-cli -p sff-gui
```

---

## Verification & Release History

- **GitHub Actions CI:** 4/4 runs passing on `main` (Ubuntu 24.04: `clippy --no-deps -D warnings`, full test suite, and release build).
- **Automated test suite (`33/33` passed):**
  - `24/24` `sff-core` unit tests (`bug_report`, `device_cert`, `env_detect`, `fast_mode`, `history`, `integrity` + all 3 `ConflictPolicy` modes, `logging` redaction & WARN/ERROR-only filtering, `net_diag`, `peers`, `protocol`, `settings`, `stats`, `updater` semver/SHA-256/cooldown/mock 404)
  - `3/3` Protocol v2.2 integration tests (`crates/sff-core/tests/protocol_v2.rs`): mTLS pinning against upstream `localsend` core, dual-stack IPv6 + HTTP fallback, browser reverse-transfer download API
  - `3/3` resumable & trust engine tests (`crates/sff-core/tests/m2_engine.rs`): simulated drop + exact `1 MiB` offset resume, `SkipIdentical` zero-byte retransfer, trusted mTLS auto-accept into custom `save_dir`
  - `3/3` `sff-v1` fast-mode tests (`crates/sff-core/tests/m4_fast_mode.rs`): 4-stream parallel transfer matching `BLAKE3`, nested directory batching, instant text delivery
- **Platform notes:** Verified live on Fedora 45 (COSMIC Wayland, `wlp194s0`, release binaries installed to `~/.local/bin`, zero-warning GUI launch, `sff sysinfo`, `sff update --check`, `sff bug-report`, and `GNOME`/`KDE`/`COSMIC` XDG `install-desktop` checks). The CachyOS/Arch `pacman` installer path and `PKGBUILD` are syntax-checked and ready for live testing on Arch/CachyOS. Upstream LocalSend interop has been tested against `localsend` core on the same host (not yet against a separate physical device on the LAN), and receiving `sff-v1` / clipboard text currently runs via `sff serve --fast-port`.

See [`CHANGELOG.md`](CHANGELOG.md) for the full release history from **`v0.1.0`** through **`v0.7.0`**.

---

## Brand Identity & Attribution

<table>
  <tr>
    <td width="76" align="center" valign="middle"><img src="assets/sff-mark.svg" alt="SFF app mark" width="58" height="58"></td>
    <td>
      <strong>Visual system:</strong> Warm espresso surfaces, frosted cream glass washes, subtle matte paper grain, and dim Venetian-red accents — documented in <a href="design%20specs.md"><code>design specs.md</code></a>. All marks, banners, diagrams, badges, and icons are hand-authored SVGs under <code>assets/</code>.<br>
      <strong>Upstream attribution:</strong> Built on <strong><a href="https://github.com/localsend/localsend">LocalSend</a></strong>'s Apache-2.0 Rust protocol core (<code>packages/core</code>). SFF is an independent derivative project and is not endorsed by LocalSend. See <a href="LICENSE"><code>LICENSE</code></a> and <a href="NOTICE"><code>NOTICE</code></a> for full licensing details.
    </td>
  </tr>
</table>
