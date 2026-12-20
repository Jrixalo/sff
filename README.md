<p align="center">
  <img src="assets/hero-banner.svg" alt="SFF — Somewhat Fucking Fast" width="100%">
</p>

<p align="center">
  <img src="assets/badge-protocol.svg" alt="Protocol v2.2" height="28">&nbsp;
  <img src="assets/badge-stack.svg" alt="Rust + GTK4" height="28">&nbsp;
  <img src="assets/badge-tests.svg" alt="22/22 Tests Passing" height="28">&nbsp;
  <img src="assets/badge-license.svg" alt="Apache-2.0 License" height="28">
</p>

<p align="center">
  Native, cross-distro Linux LAN file transfers built in <strong>Rust + GTK4 / libadwaita</strong> on top of LocalSend's Protocol v2.2 Rust core (<code>packages/core</code>).<br>
  No cloud. No accounts. Direct peer-to-peer transfers over your local network.
</p>

<p align="center">
  <code>io.github.jrixalo.sff</code> &nbsp;·&nbsp; <a href="#sff-cli-reference">CLI Reference</a> &nbsp;·&nbsp; <a href="#build--run">Build &amp; Run</a> &nbsp;·&nbsp; <a href="CHANGELOG.md">Changelog</a> &nbsp;·&nbsp; <a href="design%20specs.md">Design Specs</a> &nbsp;·&nbsp; <a href="NOTICE">Attribution</a>
</p>

---

## Transfer Pipeline

<p align="center">
  <img src="assets/architecture.svg" alt="SFF Protocol v2.2 transfer pipeline: Discover, Trust and Pin, Stage and Verify, Atomic Commit" width="100%">
</p>

---

## Implemented (Milestones 1–5)

<table>
  <tr>
    <td width="40" align="center" valign="top"><img src="assets/icons/identity.svg" alt="" width="24" height="24"></td>
    <td><strong>Device identity &amp; SHA-256 TLS pinning</strong><br>
    Generates and persists a self-signed RSA-2048 X.509 certificate under <code>~/.config/sff/identity</code> (<code>0600</code> on <code>key.pem</code>) via <code>localsend::crypto::cert</code>, exposing its uppercase hex SHA-256 DER fingerprint for mTLS pinning. (<code>crates/sff-core/src/device_cert.rs</code>)</td>
  </tr>
  <tr>
    <td width="40" align="center" valign="top"><img src="assets/icons/peers.svg" alt="" width="24" height="24"></td>
    <td><strong>Peer store, trust rules &amp; per-device save folders</strong><br>
    Persists remembered, pinned, and trusted peers in <code>~/.local/share/sff/peers.json</code>. Supports <code>pin</code>, <code>unpin</code>, <code>trust</code> (mTLS-verified fingerprint required), <code>untrust</code>, per-device <code>save_dir</code>, and IPv4 / IPv6 / scoped IPv6 addressing. (<code>crates/sff-core/src/peers.rs</code>)</td>
  </tr>
  <tr>
    <td width="40" align="center" valign="top"><img src="assets/icons/protocol.svg" alt="" width="24" height="24"></td>
    <td><strong>Protocol v2.2 dual-stack engine</strong><br>
    Binds IPv4 (<code>0.0.0.0</code>) and IPv6 (<code>[::]</code>) with UDP multicast on <code>224.0.0.167</code> and <code>ff12::fd3a:e420</code>, interface pinning (<code>--interface</code>), default virtual-bridge filtering, and automatic HTTPS-to-HTTP fallback. Browser reverse-transfer sharing serves <code>GET /</code> plus <code>prepare-download</code> / <code>download</code>. (<code>crates/sff-core/src/protocol.rs</code>)</td>
  </tr>
  <tr>
    <td width="40" align="center" valign="top"><img src="assets/icons/verify.svg" alt="" width="24" height="24"></td>
    <td><strong>Resumable staging, ConflictPolicy &amp; verification</strong><br>
    Tracks interrupted <code>*.sff.part</code> transfers in <code>~/.local/share/sff/resume.json</code> with offset-based TCP resume (<code>--resume-port</code>, default constant <code>53318</code>), preserving partial files on drops and discarding on checksum mismatch. Full <code>ConflictPolicy</code> (<code>SkipIdentical</code> at <code>prepare-upload</code>, <code>AutoRename</code>, <code>Overwrite</code>), SHA-256 verification, streaming <code>BLAKE3</code> hashing, and atomic rename. (<code>resume.rs</code>, <code>integrity.rs</code>)</td>
  </tr>
  <tr>
    <td width="40" align="center" valign="top"><img src="assets/icons/share.svg" alt="" width="24" height="24"></td>
    <td><strong>Live GTK4 / libadwaita GUI (<code>sff-gui</code>)</strong><br>
    Warm frosted-glass theme with zero compositor-specific blur hacks (GNOME, KDE, Hyprland, Sway, X11). <strong>Send</strong> (drag-and-drop, file picker, Wayland <strong>Send Clipboard</strong> button via <code>sff-v1</code>, multicast discovery, live MB/s + ETA bar), <strong>Receive</strong> (listener toggle, save folder, conflict policy, auto-accept/HTTP switches), <strong>History</strong> (searchable <code>history.json</code> + open folder), and <strong>Network</strong> (identity copy, interface pin, firewall check + copyable fix), plus toasts and desktop notifications.</td>
  </tr>
  <tr>
    <td width="40" align="center" valign="top"><img src="assets/icons/protocol.svg" alt="" width="24" height="24"></td>
    <td><strong>Optional <code>sff-v1</code> fast mode &amp; OS integration</strong><br>
    Parallel 4-stream offset chunking with <code>BLAKE3</code> verification and atomic rename, recursive batched directory transfers with path-traversal protection, and instant UTF-8 text/clipboard sync on port <code>53319</code> (<code>crates/sff-core/src/fast_mode.rs</code>). Ships user-level Nautilus/Dolphin actions, <code>.desktop</code>, SVG icon, and <code>systemd --user</code> unit installed cleanly via <code>sff install-desktop</code>.</td>
  </tr>
  <tr>
    <td width="40" align="center" valign="top"><img src="assets/icons/share.svg" alt="" width="24" height="24"></td>
    <td><strong>CI &amp; cross-distro packaging</strong><br>
    GitHub Actions CI (<code>.github/workflows/ci.yml</code>) runs <code>clippy --no-deps -D warnings</code>, tests, and release builds on every push/PR. Tagged releases (<code>.github/workflows/release.yml</code>) build static musl <code>sff</code> binaries (<code>x86_64</code>, <code>aarch64</code>), Fedora RPM (<code>packaging/sff.spec</code>), AppImage (<code>packaging/build-appimage.sh</code>), and Flatpak bundle (<code>packaging/io.github.jrixalo.sff.yml</code>, GNOME 50) with AppStream metadata and <code>SHA256SUMS.txt</code>.</td>
  </tr>
  <tr>
    <td width="40" align="center" valign="top"><img src="assets/icons/diag.svg" alt="" width="24" height="24"></td>
    <td><strong>Diagnostics &amp; honest telemetry</strong><br>
    Non-root firewall checks (<code>firewalld</code>, <code>ufw</code>, <code>nftables</code>) with exact fix commands, plus rolling decimal <code>MB/s</code>, average speed, ETA, and active-interface readouts across CLI and GUI. (<code>net_diag.rs</code>, <code>stats.rs</code>, <code>history.rs</code>)</td>
  </tr>
</table>

---

## `sff` CLI Reference

| Command | Description & Options |
| :--- | :--- |
| `sff diag [--json]` | Show active LAN interfaces, filtered virtual bridges, firewall status, device alias, and SHA-256 fingerprint (`--json` outputs structured diagnostics). |
| `sff id [--regenerate]` | Display the app ID, alias, device model, SHA-256 fingerprint, and identity directory. `--regenerate` creates a new RSA-2048 self-signed certificate. |
| `sff hash <file>` | Compute and print the streaming `BLAKE3` digest and byte size of `<file>`. |
| `sff peers list` | List remembered, pinned, and trusted peers (`PIN`, `TRUST`, `AUTO`, `dir:...`). |
| `sff peers pin <target> [--alias <name>] [--port <53317>] [--fingerprint <fp>] [--http]` | Pin an existing peer or add a manual IP[:port] entry (defaults to HTTPS and port `53317`). |
| `sff peers unpin <target>` | Remove the pin flag from a peer. |
| `sff peers trust <target> [--auto-accept] [--save-dir <dir>]` | Trust a verified peer (requires SHA-256 fingerprint), optionally enabling auto-accept and a per-device save folder. |
| `sff peers untrust <target>` | Revoke trust and auto-accept for a peer. |
| `sff peers discover [--port <53317>] [--interface <name>] [--timeout <3>] [--http] [--no-http-fallback]` | Run UDP multicast discovery (`224.0.0.167` / `ff12::fd3a:e420`), probe responders, and save them to `peers.json`. |
| `sff resume list` | List paused/resumable `*.sff.part` transfers with saved offset progress. |
| `sff resume clean [--delete-files]` | Prune stale resume entries (or delete partial files too with `--delete-files`). |
| `sff text <target> <message> [--fast-port <53319>]` | Send an instant UTF-8 text or clipboard snippet over `sff-v1`. |
| `sff install-desktop` | Install `.desktop`, SVG icon, `systemd --user` service, Nautilus script, and Dolphin KIO menu into XDG user directories (no `sudo`). |
| `sff serve [--port <53317>] [--interface <name>] [--save-dir <dir>] [--conflict <auto-rename\|skip-identical\|overwrite>] [--pin <pin>] [--http] [--no-multicast] [--yes \| -y] [--resume-port <port>] [--fast-port <port>]` | Run the dual-stack Protocol v2.2 receive daemon (`--yes` auto-accepts all; trusted peers with `auto-accept` are always accepted over mTLS; `--fast-port` enables `sff-v1` fast receive). |
| `sff share <paths...> [--port <53317>] [--interface <name>] [--pin <pin>] [--http]` | Share files over the Protocol v2.2 browser reverse-transfer download URL (`--http` avoids self-signed browser warnings on trusted LANs). |
| `sff send <target> <paths...> [--port <53317>] [--interface <name>] [--pin <pin>] [--fingerprint <fp>] [--http] [--no-http-fallback] [--resume-port <port>] [--fast-port <port>] [--streams <4>]` | Send files with live `MB/s` and ETA output; pass `--resume-port` for offset-based resume or `--fast-port` / `--streams` for `sff-v1` parallel/batch transfers. |

---

## Build & Run

### Install (Fedora & CachyOS / Arch)

**One-liner (works on both Fedora and CachyOS / Arch):**
```bash
curl -fsSL https://raw.githubusercontent.com/Jrixalo/sff/main/install.sh | bash
```

**Or from a local clone:**
```bash
git clone https://github.com/Jrixalo/sff.git && cd sff && ./install.sh
```

**Native package on CachyOS / Arch (`makepkg`):**
```bash
git clone https://github.com/Jrixalo/sff.git && cd sff/packaging && makepkg -si
```

`install.sh` auto-detects `dnf` / `pacman`, installs build deps and user-space `rustup` if missing, builds `sff` + `sff-gui`, installs desktop/file-manager integration, and checks your firewall with `sff diag`. Useful flags: `--cli-only`, `--enable-service`, `--prefix <dir>`, `--skip-deps`, `--uninstall`.

### Manual build

```bash
# Run unit and integration tests
cargo test -p sff-core -p sff-cli -p sff-gui

# Show identity and network/firewall diagnostics
cargo run -p sff-cli -- diag

# Start receiving with duplicate skipping + resumable sidecar
cargo run -p sff-cli -- serve --interface wlp194s0 --conflict skip-identical --resume-port 53318 --yes

# Share a file for browser or curl download
cargo run -p sff-cli -- share ./file.txt --http

# Install desktop icon, .desktop, systemd --user unit, and Nautilus/Dolphin actions (no sudo)
cargo run -p sff-cli -- install-desktop

# Launch the native GTK4/libadwaita GUI
cargo run -p sff-gui
```

**Build requirements:** Rust (`rust-toolchain.toml`), `gtk4-devel`, `libadwaita-devel`, `glib2-devel`, `openssl-devel`, and `pkg-config`.

---

## Verification Status

- **Automated checks (`22/22` passed, `clippy` clean):**
  - `13/13` `sff-core` unit tests (`device_cert`, `fast_mode` path traversal rejection, `history`, `integrity` + all 3 `ConflictPolicy` modes, `net_diag`, `peers` trust/auto-accept/save dir, `protocol`, `stats` decimal `MB/s` & ETA)
  - `3/3` Protocol v2.2 integration tests (`crates/sff-core/tests/protocol_v2.rs`): mTLS HTTPS pinning against upstream `localsend` core, dual-stack IPv6 + HTTP fallback, and browser reverse-transfer download API
  - `3/3` M2 engine integration tests (`crates/sff-core/tests/m2_engine.rs`): simulated Wi-Fi drop + resume from exact saved `1 MiB` offset, `SkipIdentical` zero-byte retransfer over Protocol v2.2, and trusted mTLS auto-accept into custom `save_dir` while untrusted senders are declined
  - `3/3` M4 `sff-v1` fast-mode integration tests (`crates/sff-core/tests/m4_fast_mode.rs`): 4-stream parallel transfer matching `BLAKE3`, batched recursive directory transfer preserving nested paths, and instant text delivery
- **Live checks (Fedora 45, ROG Flow Z13, `wlp194s0`):** `sff id`, `sff diag`, dual-stack `sff serve` + `sff send` (exact `BLAKE3` match), `sff share --http` with `curl`, `sff peers pin/list/unpin`, `sff resume list`, `sff install-desktop` (verified in temp `HOME`), and zero-warning Wayland launch of `sff-gui`.
- **Notes:** Receiving `sff-v1` / clipboard text runs via `sff serve --fast-port` (not yet toggled inside `sff-gui`'s Receive tab). GitHub Actions CI/release workflows and packaging specs are validated locally (YAML/XML/shell) and ready for their first remote run and second-distro check. Upstream interoperability has been verified against **`localsend` core's HTTP/TLS server** in-process and live CLI transfers on the same host — not yet against a separate physical LocalSend device (e.g., phone or second computer) on the LAN.

---

## Roadmap

| Milestone | Scope | Status |
| :--- | :--- | :--- |
| **M0** | Clean Rust + GTK4/libadwaita workspace, build tuning, diagnostics & GUI shell | Complete |
| **M1** | Protocol v2.2 end-to-end: TLS pinning, peer store, multicast, `serve`/`share`/`send` | Complete |
| **M2** | Resumable offsets (`resume.json` + `--resume-port`), full `ConflictPolicy`, trusted auto-accept & per-device folders, `MB/s` + ETA | Complete |
| **M3** | Live `sff-gui` (`Send`/`Receive`/`History`/`Network`), warm frosted-glass theme, toasts & notifications *(optional tray icon follow-up)* | Complete |
| **M4** | Optional `sff-v1` fast mode, text/clipboard sync, `systemd --user` setup, Nautilus/Dolphin action | Complete |
| **M5** | GitHub Actions CI, Flatpak, static `sff` CLI (`x86_64` + `aarch64`), Fedora RPM & AppImage | Ready (pending first tag & cross-distro test) |

---

## Visual Identity & Credits

<table>
  <tr>
    <td width="72" align="center" valign="middle"><img src="assets/sff-mark.svg" alt="SFF app mark" width="56" height="56"></td>
    <td>
      <strong>Brand &amp; UI system:</strong> Warm espresso surfaces, frosted cream glass layering, subtle matte grain, and dim Venetian-red accents — documented in <a href="design%20specs.md"><code>design specs.md</code></a>. All marks, banners, diagrams, badges, and icons live as crisp hand-authored SVGs under <code>assets/</code>.<br>
      <strong>Upstream credit:</strong> Built on <strong><a href="https://github.com/localsend/localsend">LocalSend</a></strong>'s Apache-2.0 Rust protocol core (<code>packages/core</code>). See <a href="LICENSE"><code>LICENSE</code></a> and <a href="NOTICE"><code>NOTICE</code></a> for full attribution.
    </td>
  </tr>
</table>
