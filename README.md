<p align="center">
  <img src="assets/hero-banner.svg" alt="SFF — Somewhat Fucking Fast" width="100%">
</p>

<p align="center">
  <img src="assets/badge-protocol.svg" alt="Protocol v2.2" height="28">&nbsp;
  <img src="assets/badge-stack.svg" alt="Rust + GTK4" height="28">&nbsp;
  <img src="assets/badge-tests.svg" alt="12/12 Tests Passing" height="28">&nbsp;
  <img src="assets/badge-license.svg" alt="Apache-2.0 License" height="28">
</p>

<p align="center">
  Native, cross-distro Linux LAN file transfers built in <strong>Rust + GTK4 / libadwaita</strong> on top of LocalSend's Protocol v2.2 Rust core (<code>packages/core</code>).<br>
  No cloud. No accounts. Direct peer-to-peer transfers over your local network.
</p>

<p align="center">
  <code>io.github.jrixalo.sff</code> &nbsp;·&nbsp; <a href="#sff-cli-reference">CLI Reference</a> &nbsp;·&nbsp; <a href="#build--run">Build &amp; Run</a> &nbsp;·&nbsp; <a href="design%20specs.md">Design Specs</a> &nbsp;·&nbsp; <a href="NOTICE">Attribution</a>
</p>

---

## Transfer Pipeline

<p align="center">
  <img src="assets/architecture.svg" alt="SFF Protocol v2.2 transfer pipeline: Discover, Authenticate, Stage and Verify, Atomic Commit" width="100%">
</p>

---

## Milestone 1 — Implemented

<table>
  <tr>
    <td width="40" align="center" valign="top"><img src="assets/icons/identity.svg" alt="" width="24" height="24"></td>
    <td><strong>Device identity &amp; SHA-256 TLS pinning</strong><br>
    Generates and persists a self-signed RSA-2048 X.509 certificate under <code>~/.config/sff/identity</code> (<code>0600</code> on <code>key.pem</code>) via <code>localsend::crypto::cert</code>, exposing its uppercase hex SHA-256 DER fingerprint for mTLS pinning. (<code>crates/sff-core/src/device_cert.rs</code>)</td>
  </tr>
  <tr>
    <td width="40" align="center" valign="top"><img src="assets/icons/peers.svg" alt="" width="24" height="24"></td>
    <td><strong>Persistent peer store &amp; manual addressing</strong><br>
    Saves remembered and pinned peers in <code>~/.local/share/sff/peers.json</code> with <code>pin</code>, <code>unpin</code>, and <code>upsert</code>. Resolves by case-insensitive alias, fingerprint prefix (&ge;8 chars), or IP. Parses IPv4 (<code>192.168.0.5[:port]</code>), IPv6 (<code>[::1]:port</code>, <code>::1</code>), and scoped IPv6 (<code>[fe80::1%wlp194s0]:port</code>). (<code>crates/sff-core/src/peers.rs</code>)</td>
  </tr>
  <tr>
    <td width="40" align="center" valign="top"><img src="assets/icons/protocol.svg" alt="" width="24" height="24"></td>
    <td><strong>Protocol v2.2 dual-stack engine</strong><br>
    Binds both IPv4 (<code>0.0.0.0</code>) and IPv6 (<code>[::]</code>) with UDP multicast on <code>224.0.0.167</code> and <code>ff12::fd3a:e420</code>. Supports interface pinning (<code>--interface</code>) and filters out container/VM bridges (<code>docker</code>, <code>podman</code>, <code>br-</code>, <code>veth</code>, <code>virbr</code>, <code>cni-</code>, <code>flannel</code>, <code>kube</code>, <code>tun</code>, <code>tap</code>) by default. Falls back from HTTPS to plain HTTP when HTTPS is unreachable unless <code>--no-http-fallback</code> is set. (<code>crates/sff-core/src/protocol.rs</code>)</td>
  </tr>
  <tr>
    <td width="40" align="center" valign="top"><img src="assets/icons/verify.svg" alt="" width="24" height="24"></td>
    <td><strong>Safe staging, verification &amp; atomic commit</strong><br>
    Incoming files stream to <code>*.sff.part</code> temp paths, verify sender-provided SHA-256 checksums via <code>packages/core</code>, compute a streaming <code>BLAKE3</code> digest, and atomically rename into <code>save_dir</code>. Failed or aborted uploads unlink their <code>.sff.part</code> file automatically. Shutdown drops the server handle before awaiting the event loop so <code>stop()</code> never hangs. (<code>integrity.rs</code>, <code>protocol.rs</code>)</td>
  </tr>
  <tr>
    <td width="40" align="center" valign="top"><img src="assets/icons/share.svg" alt="" width="24" height="24"></td>
    <td><strong>Browser reverse-transfer sharing</strong><br>
    Serves an HTML download page plus Protocol v2.2 <code>prepare-download</code> and <code>download</code> endpoints (<code>WebMode::Download</code>) so devices without SFF installed can pull files straight from a browser or <code>curl</code>.</td>
  </tr>
  <tr>
    <td width="40" align="center" valign="top"><img src="assets/icons/diag.svg" alt="" width="24" height="24"></td>
    <td><strong>Diagnostics, live stats &amp; GTK4/libadwaita shell</strong><br>
    Non-root firewall detection (<code>firewalld</code>, <code>ufw</code>, <code>nftables</code>) with exact fix commands, rolling throughput/ETA calculation (<code>stats.rs</code>), and a native Wayland + X11 <code>sff-gui</code> shell with <code>Send</code>, <code>Receive</code>, <code>History</code>, and live <code>Network</code> diagnostics views.</td>
  </tr>
</table>

---

## `sff` CLI Reference

| Command | Description & Options |
| :--- | :--- |
| `sff diag [--json]` | Show active LAN interfaces, filtered virtual bridges, firewall status, device alias, and SHA-256 fingerprint (`--json` outputs structured diagnostics). |
| `sff id [--regenerate]` | Display the app ID, alias, device model, SHA-256 fingerprint, and identity directory. `--regenerate` creates a new RSA-2048 self-signed certificate. |
| `sff hash <file>` | Compute and print the streaming `BLAKE3` digest and byte length of `<file>`. |
| `sff peers list` | List remembered and pinned peers with address, protocol, and fingerprint prefix. |
| `sff peers pin <target> [--alias <name>] [--port <53317>] [--fingerprint <fp>] [--http]` | Pin an existing peer or add a manual IP[:port] entry (defaults to HTTPS and port `53317`). |
| `sff peers unpin <target>` | Remove the pin flag from a peer matching alias, IP, or fingerprint prefix. |
| `sff peers discover [--port <53317>] [--interface <name>] [--timeout <3>] [--http] [--no-http-fallback]` | Run UDP multicast discovery (`224.0.0.167` / `ff12::fd3a:e420`), probe responders, and save them to `peers.json`. |
| `sff serve [--port <53317>] [--interface <name>] [--save-dir <dir>] [--pin <pin>] [--http] [--no-multicast] [--yes \| -y]` | Run the dual-stack Protocol v2.2 receive daemon (`save-dir` defaults to `~/Downloads`; `--yes` auto-accepts incoming transfers for headless/`systemd --user` use). |
| `sff share <paths...> [--port <53317>] [--interface <name>] [--pin <pin>] [--http]` | Share files over the Protocol v2.2 browser reverse-transfer download URL (`--http` avoids browser self-signed cert warnings on trusted LANs). |
| `sff send <target> <paths...> [--port <53317>] [--pin <pin>] [--fingerprint <fp>] [--http] [--no-http-fallback]` | Send files to a peer by alias, pinned name, fingerprint prefix, IPv4, or `[IPv6]:port` with live speed and ETA output. |

---

## Build & Run

```bash
# Run unit and integration tests
cargo test -p sff-core -p sff-cli -p sff-gui

# Show identity and network/firewall diagnostics
cargo run -p sff-cli -- diag

# Start receiving on a pinned interface (auto-accept)
cargo run -p sff-cli -- serve --interface wlp194s0 --yes

# Share a file for browser or curl download
cargo run -p sff-cli -- share ./file.txt --http

# Launch the native GTK4/libadwaita GUI
cargo run -p sff-gui
```

**Build requirements:** Rust (`rust-toolchain.toml`), `gtk4-devel`, `libadwaita-devel`, `glib2-devel`, `openssl-devel`, and `pkg-config`.

---

## Verification Status

- **Automated tests (`12/12` passed):** `9/9` `sff-core` unit tests plus `3/3` integration tests in `crates/sff-core/tests/protocol_v2.rs`:
  - HTTPS mTLS transfer with SHA-256 fingerprint pinning against upstream `localsend` core
  - Dual-stack IPv6 (`[::1]`) receive server with automatic HTTP fallback
  - Browser reverse-transfer download URL (`GET /`, `prepare-download`, and `download`)
- **Live CLI checks (Fedora 45, ROG Flow Z13, `wlp194s0`):**
  - `sff id` and `sff diag` verified (`firewalld` TCP/UDP `53317` detected open).
  - `sff serve` (dual-stack TLS + multicast on `224.0.0.167` / `ff12::fd3a:e420`) paired with `sff send` matched byte-for-byte via `BLAKE3`.
  - `sff share --http` verified with `curl` (`GET /` HTTP `200`, exact `BLAKE3` match).
  - `sff peers pin`, `list`, and `unpin` verified.
- **Interoperability note:** Upstream interoperability has been verified against **`localsend` core's HTTP/TLS server** in-process and live CLI transfers on the same host — not yet against a separate physical LocalSend device (e.g., phone or second computer) on the LAN.

---

## Roadmap

| Milestone | Scope | Status |
| :--- | :--- | :--- |
| **M0** | Clean Rust + GTK4/libadwaita workspace, build tuning, diagnostics & GUI shell | Complete |
| **M1** | Protocol v2.2 end-to-end: TLS pinning, peer store, multicast, `serve`/`share`/`send` | Complete |
| **M2** | Resumable transfers on Wi-Fi drops, full `ConflictPolicy` wiring, trusted auto-accept & per-device folders | Next |
| **M3** | Live `Send`/`Receive`/`History`/`Network` UI in `sff-gui`, tray icon, XDG portals, dark-glass theme | Planned |
| **M4** | Optional `sff-v1` fast mode, clipboard sync, `systemd --user` setup, Nautilus/Dolphin action | Planned |
| **M5** | GitHub Actions CI, Flatpak, static `sff` CLI (`x86_64` + `aarch64`), Fedora RPM & AppImage | Planned |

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
