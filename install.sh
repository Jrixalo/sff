#!/usr/bin/env bash
set -euo pipefail

# Somewhat Fucking Fast (SFF) cross-distro installer
# Tested design targets: Fedora (dnf) and CachyOS / Arch Linux (pacman).
#
# Usage:
#   ./install.sh [options]
#   curl -fsSL https://raw.githubusercontent.com/Jrixalo/sff/main/install.sh | bash
#
# Options:
#   --prefix <dir>      Install prefix (default: "$HOME/.local")
#   --cli-only          Build and install only the `sff` CLI/daemon (no GTK4 deps)
#   --skip-deps         Do not install system packages via dnf/pacman
#   --enable-service    Enable and start `sff.service` (`systemctl --user`)
#   --no-firewall-hint  Skip running `sff diag` at the end
#   --uninstall         Remove installed binaries and user desktop integration
#   -h, --help          Show this help

REPO_URL="https://github.com/Jrixalo/sff.git"
PREFIX="${HOME}/.local"
CLI_ONLY=0
SKIP_DEPS=0
ENABLE_SERVICE=0
SHOW_DIAG=1
UNINSTALL=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix)
      [[ $# -ge 2 ]] || { echo "Missing argument for --prefix" >&2; exit 1; }
      PREFIX="$2"
      shift 2
      ;;
    --cli-only)
      CLI_ONLY=1
      shift
      ;;
    --skip-deps)
      SKIP_DEPS=1
      shift
      ;;
    --enable-service)
      ENABLE_SERVICE=1
      shift
      ;;
    --no-firewall-hint)
      SHOW_DIAG=0
      shift
      ;;
    --uninstall)
      UNINSTALL=1
      shift
      ;;
    -h|--help)
      sed -n '3,19p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "Unknown option: $1 (try --help)" >&2
      exit 1
      ;;
  esac
done

BIN_DIR="${PREFIX}/bin"
DATA_HOME="${XDG_DATA_HOME:-${HOME}/.local/share}"
CONFIG_HOME="${XDG_CONFIG_HOME:-${HOME}/.config}"

log() { printf '\033[1;31m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[warn]\033[0m %s\n' "$*" >&2; }

detect_distro() {
  DISTRO_ID="unknown"
  DISTRO_LIKE=""
  if [[ -r /etc/os-release ]]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    DISTRO_ID="${ID:-unknown}"
    DISTRO_LIKE="${ID_LIKE:-}"
  fi
}

is_fedora() {
  [[ "${DISTRO_ID}" == "fedora" || " ${DISTRO_LIKE} " == *" fedora "* ]]
}

is_arch_like() {
  [[ "${DISTRO_ID}" == "cachyos" || "${DISTRO_ID}" == "arch" || "${DISTRO_ID}" == "endeavouros" || "${DISTRO_ID}" == "manjaro" || " ${DISTRO_LIKE} " == *" arch "* ]]
}

do_uninstall() {
  log "Uninstalling SFF from ${PREFIX} and XDG user directories..."
  if command -v systemctl >/dev/null 2>&1; then
    systemctl --user disable --now sff.service >/dev/null 2>&1 || true
  fi
  rm -f \
    "${BIN_DIR}/sff" \
    "${BIN_DIR}/sff-gui" \
    "${DATA_HOME}/applications/io.github.jrixalo.sff.desktop" \
    "${DATA_HOME}/icons/hicolor/scalable/apps/io.github.jrixalo.sff.svg" \
    "${CONFIG_HOME}/systemd/user/sff.service" \
    "${DATA_HOME}/nautilus/scripts/Send with SFF" \
    "${DATA_HOME}/kio/servicemenus/sff-send.desktop" \
    "${HOME}/.local/share/applications/io.github.jrixalo.sff.desktop" \
    "${HOME}/.local/share/icons/hicolor/scalable/apps/io.github.jrixalo.sff.svg" \
    "${HOME}/.config/systemd/user/sff.service" \
    "${HOME}/.local/share/nautilus/scripts/Send with SFF" \
    "${HOME}/.local/share/kio/servicemenus/sff-send.desktop"
  command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "${DATA_HOME}/applications" >/dev/null 2>&1 || true
  command -v gtk-update-icon-cache >/dev/null 2>&1 && gtk-update-icon-cache -q -t -f "${DATA_HOME}/icons/hicolor" >/dev/null 2>&1 || true
  log "Uninstalled. User identity/history/peers under ~/.config/sff and ~/.local/share/sff were left intact."
  exit 0
}

install_system_deps() {
  if [[ "${SKIP_DEPS}" -eq 1 ]]; then
    log "Skipping system dependency installation (--skip-deps)"
    return 0
  fi

  if is_fedora; then
    local pkgs=(gcc pkgconf-pkg-config git curl)
    if [[ "${CLI_ONLY}" -eq 0 ]]; then
      pkgs+=(gtk4-devel libadwaita-devel glib2-devel)
    fi
    if ! rpm -q "${pkgs[@]}" >/dev/null 2>&1; then
      log "Detected Fedora (${DISTRO_ID}); installing build dependencies via dnf..."
      sudo dnf install -y "${pkgs[@]}"
    else
      log "Detected Fedora (${DISTRO_ID}); build dependencies already installed."
    fi
  elif is_arch_like; then
    local pkgs=(base-devel pkgconf git curl)
    if [[ "${CLI_ONLY}" -eq 0 ]]; then
      pkgs+=(gtk4 libadwaita glib2)
    fi
    log "Detected CachyOS/Arch (${DISTRO_ID}); ensuring build dependencies via pacman..."
    sudo pacman -S --needed --noconfirm "${pkgs[@]}"
  else
    warn "Unrecognized distro (${DISTRO_ID}). Make sure gcc/clang, pkg-config, git, curl"
    if [[ "${CLI_ONLY}" -eq 0 ]]; then
      warn "and GTK4 (>= 4.14) + libadwaita (>= 1.5) development headers are installed."
    fi
  fi
}

ensure_rust() {
  if [[ -d "${HOME}/.cargo/bin" ]]; then
    export PATH="${HOME}/.cargo/bin:${PATH}"
  fi
  if ! command -v cargo >/dev/null 2>&1; then
    log "Rust not found; installing rustup in user space (no sudo)..."
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --no-modify-path
    export PATH="${HOME}/.cargo/bin:${PATH}"
  fi
  if ! command -v rustup >/dev/null 2>&1; then
    warn "cargo found without rustup; ensure your Rust version matches rust-toolchain.toml."
  fi
}

prepare_source() {
  SCRIPT_DIR=""
  if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
    SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  fi

  if [[ -n "${SCRIPT_DIR}" && -f "${SCRIPT_DIR}/Cargo.toml" && -d "${SCRIPT_DIR}/crates/sff-cli" ]]; then
    SRC_DIR="${SCRIPT_DIR}"
    CLEANUP_DIR=""
    log "Using local checkout at ${SRC_DIR}"
  else
    CLEANUP_DIR="$(mktemp -d -t sff-install.XXXXXX)"
    SRC_DIR="${CLEANUP_DIR}/sff"
    log "Cloning ${REPO_URL} into temporary directory..."
    git clone --depth 1 "${REPO_URL}" "${SRC_DIR}"
  fi
}

main() {
  detect_distro

  if [[ "${UNINSTALL}" -eq 1 ]]; then
    do_uninstall
  fi

  install_system_deps
  ensure_rust
  prepare_source
  trap '[[ -n "${CLEANUP_DIR:-}" ]] && rm -rf "${CLEANUP_DIR}"' EXIT

  pushd "${SRC_DIR}" >/dev/null
  if [[ "${CLI_ONLY}" -eq 1 ]]; then
    log "Building release sff CLI..."
    cargo build --release --locked -p sff-cli
  else
    log "Building release sff CLI and sff-gui..."
    cargo build --release --locked -p sff-cli -p sff-gui
  fi

  mkdir -p "${BIN_DIR}"
  install -Dm0755 target/release/sff "${BIN_DIR}/sff"
  if [[ "${CLI_ONLY}" -eq 0 ]]; then
    install -Dm0755 target/release/sff-gui "${BIN_DIR}/sff-gui"
  fi
  popd >/dev/null

  log "Installing desktop entry, icon, systemd --user unit, and Nautilus/Dolphin actions..."
  "${BIN_DIR}/sff" install-desktop

  # Keep sff.service and desktop launcher working for custom --prefix paths.
  # (`sff install-desktop` currently writes directly under ~/.config and ~/.local/share.)
  if [[ "${PREFIX}" != "${HOME}/.local" ]]; then
    local unit="${HOME}/.config/systemd/user/sff.service"
    local desktop="${HOME}/.local/share/applications/io.github.jrixalo.sff.desktop"
    [[ -f "${unit}" ]] && sed -i "s|%h/.local/bin/sff|${BIN_DIR}/sff|g" "${unit}"
    [[ -f "${desktop}" ]] && sed -i "s|^Exec=sff-gui|Exec=${BIN_DIR}/sff-gui|g" "${desktop}"
  fi

  command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "${DATA_HOME}/applications" >/dev/null 2>&1 || true
  command -v gtk-update-icon-cache >/dev/null 2>&1 && gtk-update-icon-cache -q -t -f "${DATA_HOME}/icons/hicolor" >/dev/null 2>&1 || true

  if [[ "${ENABLE_SERVICE}" -eq 1 ]]; then
    if command -v systemctl >/dev/null 2>&1; then
      log "Enabling and starting sff.service..."
      systemctl --user daemon-reload
      systemctl --user enable --now sff.service
    else
      warn "systemctl not found; skipping --enable-service."
    fi
  fi

  log "Installed $("${BIN_DIR}/sff" --version) to ${BIN_DIR}"
  if [[ ":${PATH}:" != *":${BIN_DIR}:"* ]]; then
    warn "${BIN_DIR} is not in your PATH. Add: export PATH=\"${BIN_DIR}:\$PATH\""
  fi

  if [[ "${SHOW_DIAG}" -eq 1 ]]; then
    echo
    "${BIN_DIR}/sff" diag || true
  fi
}

main "$@"
