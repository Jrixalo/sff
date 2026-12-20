# SFF — Somewhat Fucking Fast

Fast, native, cross-distro Linux LAN file transfers built in **Rust + GTK4 / libadwaita**, powered by LocalSend's Protocol v2.2 Rust core (`packages/core`).

- **App ID:** `io.github.jrixalo.sff`
- **CLI:** `sff`
- **GUI:** `sff-gui` (native Wayland & X11, GNOME/KDE/Hyprland/Sway)
- **License:** Apache-2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE)

## Status (early scaffold)

Working today:
- `sff diag [--json]` — active LAN interface detection, virtual bridge filtering (`docker`/`podman`/`veth`/`virbr`), and non-root firewall checks (`firewalld`, `ufw`, `nftables`) with exact fix commands.
- `sff hash <file>` — streaming `BLAKE3` file digest.
- `sff-gui` — GTK4/libadwaita shell (`Send`, `Receive`, `History`, and live `Network` diagnostics).
- `sff-core` primitives — `.part` staging, atomic finalize, conflict policy, and rolling throughput/ETA stats.

Next up:
- Protocol v2.2 server/client wiring (`sff serve`, `sff send`, peer discovery, interop with LocalSend)
- Resumable transfers & optional `sff-v1` fast mode
- Trusted auto-accept & per-device save folders
- Instant text & clipboard sync
- Nautilus / Dolphin "Send with SFF…" action
- Flatpak, static `sff` CLI, RPM, and AppImage releases

## Build & Run

```bash
# Tests
cargo test -p sff-core -p sff-cli -p sff-gui

# CLI diagnostics
cargo run -p sff-cli -- diag

# Native GTK4/libadwaita GUI
cargo run -p sff-gui
```

Requires Rust (`rust-toolchain.toml`), `gtk4-devel`, `libadwaita-devel`, `glib2-devel`, `openssl-devel`, and `pkg-config`.

## Credits

Built on **[LocalSend](https://github.com/localsend/localsend)**'s Apache-2.0 Rust protocol core (`packages/core`). See [NOTICE](NOTICE) for full attribution.
