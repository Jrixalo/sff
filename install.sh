#!/usr/bin/env bash
set -euo pipefail

# Somewhat Fucking Fast (SFF) official universal installer
# Auto-detects Fedora (including Atomic/immutable), CachyOS / Arch Linux,
# and desktop environments (GNOME, KDE Plasma, COSMIC, headless).
#
# Usage:
#   ./install.sh [options]
#   curl -fsSL https://raw.githubusercontent.com/Jrixalo/sff/main/install.sh | bash
#
# Options:
#   --prefix <dir>      Install prefix (default: "$HOME/.local")
#   --cli-only          Install only the `sff` CLI/daemon (no GTK4 deps)
#   --from-source       Skip prebuilt release check and build from source
#   --skip-deps         Do not install system packages via dnf/pacman
#   --all-de            Install both Nautilus and Dolphin file-manager actions
#   --enable-service    Enable and start `sff.service` (`systemctl --user`)
#   --no-firewall-hint  Skip running `sff diag` at the end
#   --uninstall         Remove installed binaries and user desktop integration
#   -h, --help          Show this help

REPO_OWNER="Jrixalo"
REPO_NAME="sff"
REPO_URL="https://github.com/${REPO_OWNER}/${REPO_NAME}.git"
API_LATEST="https://api.github.com/repos/${REPO_OWNER}/${REPO_NAME}/releases/latest"
PREFIX="${HOME}/.local"
CLI_ONLY=0
FROM_SOURCE=0
SKIP_DEPS=0
ALL_DE=0
ENABLE_SERVICE=0
SHOW_DIAG=1
UNINSTALL=0
CLEANUP_DIR=""

usage() {
  cat <<'EOF'
Somewhat Fucking Fast (SFF) official universal installer
Auto-detects Fedora (including Atomic/immutable), CachyOS / Arch Linux,
and desktop environments (GNOME, KDE Plasma, COSMIC, headless).

Usage:
  ./install.sh [options]
  curl -fsSL https://raw.githubusercontent.com/Jrixalo/sff/main/install.sh | bash

Options:
  --prefix <dir>      Install prefix (default: "$HOME/.local")
  --cli-only          Install only the `sff` CLI/daemon (no GTK4 deps)
  --from-source       Skip prebuilt release check and build from source
  --skip-deps         Do not install system packages via dnf/pacman
  --all-de            Install both Nautilus and Dolphin file-manager actions
  --enable-service    Enable and start `sff.service` (`systemctl --user`)
  --no-firewall-hint  Skip running `sff diag` at the end
  --uninstall         Remove installed binaries and user desktop integration
  -h, --help          Show this help
EOF
}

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
    --from-source)
      FROM_SOURCE=1
      shift
      ;;
    --skip-deps)
      SKIP_DEPS=1
      shift
      ;;
    --all-de)
      ALL_DE=1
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
      usage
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
  IS_IMMUTABLE=0
  if [[ -r /etc/os-release ]]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    DISTRO_ID="${ID:-unknown}"
    DISTRO_LIKE="${ID_LIKE:-}"
  fi
  if [[ -e /run/ostree-booted ]]; then
    IS_IMMUTABLE=1
  fi
}

detect_desktop() {
  local combined="${XDG_CURRENT_DESKTOP:-}:${DESKTOP_SESSION:-}"
  combined="${combined,,}"
  if [[ "${combined}" == *cosmic* ]]; then
    DETECTED_DE="COSMIC"
  elif [[ "${combined}" == *gnome* || "${combined}" == *ubuntu* ]]; then
    DETECTED_DE="GNOME"
  elif [[ "${combined}" == *kde* || "${combined}" == *plasma* ]]; then
    DETECTED_DE="KDE Plasma"
  elif [[ -z "${WAYLAND_DISPLAY:-}" && -z "${DISPLAY:-}" ]]; then
    DETECTED_DE="Headless"
  else
    DETECTED_DE="${XDG_CURRENT_DESKTOP:-Unknown}"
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
    "${DATA_HOME}/sff/install.json"
  if command -v systemctl >/dev/null 2>&1; then
    systemctl --user daemon-reload >/dev/null 2>&1 || true
  fi
  command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "${DATA_HOME}/applications" >/dev/null 2>&1 || true
  command -v gtk-update-icon-cache >/dev/null 2>&1 && gtk-update-icon-cache -q -t -f "${DATA_HOME}/icons/hicolor" >/dev/null 2>&1 || true
  if [[ "${DETECTED_DE}" == "KDE Plasma" ]]; then
    command -v kbuildsycoca6 >/dev/null 2>&1 && kbuildsycoca6 --noincremental >/dev/null 2>&1 || true
    command -v kbuildsycoca5 >/dev/null 2>&1 && kbuildsycoca5 --noincremental >/dev/null 2>&1 || true
  fi
  log "Uninstalled. User identity/history/peers/settings under ~/.config/sff and ~/.local/share/sff were left intact."
  exit 0
}

try_install_prebuilt_cli() {
  if [[ "${FROM_SOURCE}" -eq 1 || "${CLI_ONLY}" -eq 0 ]]; then
    return 1
  fi
  if ! command -v curl >/dev/null 2>&1 || ! command -v sha256sum >/dev/null 2>&1 || ! command -v tar >/dev/null 2>&1; then
    return 1
  fi

  local arch
  arch="$(uname -m)"
  local asset="sff-${arch}-unknown-linux-musl.tar.gz"
  local tmp_dir
  tmp_dir="$(mktemp -d -t sff-prebuilt.XXXXXX)"

  local json
  if ! json="$(curl -fsSL -H "User-Agent: sff-installer" "${API_LATEST}" 2>/dev/null)"; then
    rm -rf "${tmp_dir}"
    return 1
  fi

  local asset_url sums_url
  asset_url="$(printf '%s' "${json}" | tr ',' '\n' | grep -F "\"browser_download_url\"" | grep -F "/${asset}\"" | head -n1 | sed -E 's/.*"([^"]+)"$/\1/' || true)"
  sums_url="$(printf '%s' "${json}" | tr ',' '\n' | grep -F "\"browser_download_url\"" | grep -F "/SHA256SUMS.txt\"" | head -n1 | sed -E 's/.*"([^"]+)"$/\1/' || true)"

  if [[ -z "${asset_url}" || -z "${sums_url}" ]]; then
    rm -rf "${tmp_dir}"
    return 1
  fi

  log "Downloading prebuilt ${asset} and verifying SHA-256..."
  if ! curl -fsSL -o "${tmp_dir}/${asset}" "${asset_url}" || ! curl -fsSL -o "${tmp_dir}/SHA256SUMS.txt" "${sums_url}"; then
    rm -rf "${tmp_dir}"
    return 1
  fi

  if ! (cd "${tmp_dir}" && grep -F "${asset}" SHA256SUMS.txt | sha256sum -c - >/dev/null 2>&1); then
    warn "SHA-256 verification failed for prebuilt asset; falling back to source build."
    rm -rf "${tmp_dir}"
    return 1
  fi

  mkdir -p "${BIN_DIR}"
  tar -C "${tmp_dir}" -xzf "${tmp_dir}/${asset}" sff
  install -Dm0755 "${tmp_dir}/sff" "${BIN_DIR}/sff"
  rm -rf "${tmp_dir}"
  return 0
}

install_system_deps() {
  if [[ "${SKIP_DEPS}" -eq 1 ]]; then
    log "Skipping system dependency installation (--skip-deps)"
    return 0
  fi

  if is_fedora; then
    if [[ "${IS_IMMUTABLE}" -eq 1 ]]; then
      warn "Detected immutable Fedora (${DISTRO_ID}, ostree)."
      warn "For the GUI, prefer the Flatpak bundle from GitHub Releases rather than layering dev packages via rpm-ostree."
      warn "Continuing without modifying the host image; pass --cli-only for a static/local CLI build."
      return 0
    fi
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
    warn "Unrecognized distro (${DISTRO_ID}). Auto-install is only enabled for Fedora and CachyOS/Arch."
    warn "Ensure gcc/clang, pkg-config, git, curl"
    if [[ "${CLI_ONLY}" -eq 0 ]]; then
      warn "and GTK4 (>= 4.14) + libadwaita (>= 1.5) dev headers are installed (or use Flatpak / --cli-only)."
    fi
  fi
}

ensure_rust() {
  if ! command -v cargo >/dev/null 2>&1 && [[ -d "${HOME}/.cargo/bin" ]]; then
    export PATH="${PATH}:${HOME}/.cargo/bin"
  fi
  if ! command -v cargo >/dev/null 2>&1; then
    log "Rust not found; installing rustup in user space (no sudo)..."
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --no-modify-path
    export PATH="${PATH}:${HOME}/.cargo/bin"
  fi
}

resolve_cargo_target_dir() {
  local src_dir="$1"
  if [[ -n "${CARGO_TARGET_DIR:-}" ]]; then
    printf '%s\n' "${CARGO_TARGET_DIR}"
    return 0
  fi
  local meta_dir=""
  if command -v cargo >/dev/null 2>&1; then
    meta_dir="$(
      cargo metadata --no-deps --format-version 1 --manifest-path "${src_dir}/Cargo.toml" 2>/dev/null \
        | sed -nE 's/.*"target_directory":"([^"]+)".*/\1/p' | head -n1 || true
    )"
  fi
  if [[ -n "${meta_dir}" ]]; then
    printf '%s\n' "${meta_dir}"
  else
    printf '%s\n' "${src_dir}/target"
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

write_install_marker() {
  local version="$1"
  mkdir -p "${DATA_HOME}/sff"
  cat > "${DATA_HOME}/sff/install.json" <<EOF
{
  "install_kind": "UserLocalBin",
  "version": "${version}",
  "prefix": "${PREFIX}",
  "distro": "${DISTRO_ID}",
  "desktop_env": "${DETECTED_DE}"
}
EOF
}

main() {
  detect_distro
  detect_desktop

  if [[ "${UNINSTALL}" -eq 1 ]]; then
    do_uninstall
  fi

  log "Detected distro: ${DISTRO_ID} (immutable=${IS_IMMUTABLE}) | desktop: ${DETECTED_DE}"

  if [[ "${DETECTED_DE}" == "Headless" && "${CLI_ONLY}" -eq 0 ]]; then
    warn "No DISPLAY/WAYLAND_DISPLAY detected; consider --cli-only for headless installs."
  fi

  if try_install_prebuilt_cli; then
    log "Installed verified prebuilt sff CLI to ${BIN_DIR}/sff"
  else
    install_system_deps
    ensure_rust
    trap '[[ -n "${CLEANUP_DIR:-}" ]] && rm -rf "${CLEANUP_DIR}"' EXIT
    prepare_source

    pushd "${SRC_DIR}" >/dev/null
    local target_dir
    target_dir="$(resolve_cargo_target_dir "${SRC_DIR}")"
    if [[ "${CLI_ONLY}" -eq 1 ]]; then
      log "Building release sff CLI..."
      cargo build --release --locked -p sff-cli
    else
      log "Building release sff CLI and sff-gui..."
      cargo build --release --locked -p sff-cli -p sff-gui
    fi

    mkdir -p "${BIN_DIR}"
    install -Dm0755 "${target_dir}/release/sff" "${BIN_DIR}/sff"
    if [[ "${CLI_ONLY}" -eq 0 ]]; then
      install -Dm0755 "${target_dir}/release/sff-gui" "${BIN_DIR}/sff-gui"
    fi
    popd >/dev/null
  fi

  local desktop_args=(--prefix "${PREFIX}")
  if [[ "${ALL_DE}" -eq 1 ]]; then
    desktop_args+=(--all-de)
  fi
  if [[ "${CLI_ONLY}" -eq 1 ]]; then
    desktop_args+=(--cli-only)
  fi
  log "Installing desktop integration for ${DETECTED_DE}..."
  "${BIN_DIR}/sff" install-desktop "${desktop_args[@]}"

  local installed_ver
  installed_ver="$("${BIN_DIR}/sff" --version | awk '{print $2}')"
  write_install_marker "${installed_ver}"

  command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "${DATA_HOME}/applications" >/dev/null 2>&1 || true
  command -v gtk-update-icon-cache >/dev/null 2>&1 && gtk-update-icon-cache -q -t -f "${DATA_HOME}/icons/hicolor" >/dev/null 2>&1 || true
  if [[ "${DETECTED_DE}" == "KDE Plasma" ]]; then
    command -v kbuildsycoca6 >/dev/null 2>&1 && kbuildsycoca6 --noincremental >/dev/null 2>&1 || true
    command -v kbuildsycoca5 >/dev/null 2>&1 && kbuildsycoca5 --noincremental >/dev/null 2>&1 || true
  fi

  if [[ "${ENABLE_SERVICE}" -eq 1 ]]; then
    if command -v systemctl >/dev/null 2>&1; then
      log "Enabling and starting sff.service..."
      systemctl --user daemon-reload
      systemctl --user enable --now sff.service
    else
      warn "systemctl not found; skipping --enable-service."
    fi
  fi

  log "Installed SFF ${installed_ver} to ${BIN_DIR}"
  if [[ ":${PATH}:" != *":${BIN_DIR}:"* ]]; then
    warn "${BIN_DIR} is not in your PATH. Add: export PATH=\"${BIN_DIR}:\$PATH\""
  fi

  if [[ "${SHOW_DIAG}" -eq 1 ]]; then
    echo
    "${BIN_DIR}/sff" diag || true
  fi
}

main "$@"
