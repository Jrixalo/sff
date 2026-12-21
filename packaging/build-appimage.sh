#!/usr/bin/env bash
set -euo pipefail

# Build an SFF AppImage from release binaries in CARGO_TARGET_DIR (or target/release/).
# Requires appimagetool in PATH (https://github.com/AppImage/appimagetool).
#
# Runtime note: This AppImage bundles the SFF binaries, desktop metadata, and icon,
# and relies on host GTK4 (>= 4.14), libadwaita (>= 1.5), and GLib2 libraries so GPU/Wayland
# drivers match the host system. For a fully self-contained GNOME 50 runtime, use the Flatpak.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CACHE_BASE="${XDG_CACHE_HOME:-${HOME}/.cache}"
OUT_DIR="${1:-${SFF_DIST_DIR:-${CACHE_BASE}/sff-dist}}"
BUILD_DIR="${SFF_BUILD_DIR:-${CACHE_BASE}/sff-build}"
VERSION="${SFF_VERSION:-0.8.0}"
ARCH="${SFF_ARCH:-$(uname -m)}"

resolve_target_dir() {
  if [[ -n "${CARGO_TARGET_DIR:-}" ]]; then
    printf '%s\n' "${CARGO_TARGET_DIR}"
    return 0
  fi
  local meta_dir=""
  if command -v cargo >/dev/null 2>&1; then
    meta_dir="$(
      cargo metadata --no-deps --format-version 1 --manifest-path "${ROOT_DIR}/Cargo.toml" 2>/dev/null \
        | sed -nE 's/.*"target_directory":"([^"]+)".*/\1/p' | head -n1 || true
    )"
  fi
  if [[ -n "${meta_dir}" ]]; then
    printf '%s\n' "${meta_dir}"
  else
    printf '%s\n' "${ROOT_DIR}/target"
  fi
}

TARGET_DIR="$(resolve_target_dir)"
APPDIR="${BUILD_DIR}/SFF.AppDir"
APPIMAGE="${OUT_DIR}/SFF-${VERSION}-${ARCH}.AppImage"

for bin in sff sff-gui; do
  if [[ ! -x "${TARGET_DIR}/release/${bin}" ]]; then
    echo "Missing ${TARGET_DIR}/release/${bin}; run: cargo build --release --locked -p sff-cli -p sff-gui" >&2
    exit 1
  fi
done

if ! command -v appimagetool >/dev/null 2>&1; then
  echo "appimagetool not found in PATH" >&2
  exit 1
fi

rm -rf "${APPDIR}"
mkdir -p \
  "${APPDIR}/usr/bin" \
  "${APPDIR}/usr/share/applications" \
  "${APPDIR}/usr/share/metainfo" \
  "${APPDIR}/usr/share/icons/hicolor/scalable/apps" \
  "${OUT_DIR}"

install -Dm0755 "${TARGET_DIR}/release/sff" "${APPDIR}/usr/bin/sff"
install -Dm0755 "${TARGET_DIR}/release/sff-gui" "${APPDIR}/usr/bin/sff-gui"
install -Dm0644 "${ROOT_DIR}/packaging/io.github.jrixalo.sff.desktop" \
  "${APPDIR}/usr/share/applications/io.github.jrixalo.sff.desktop"
install -Dm0644 "${ROOT_DIR}/packaging/io.github.jrixalo.sff.metainfo.xml" \
  "${APPDIR}/usr/share/metainfo/io.github.jrixalo.sff.metainfo.xml"
install -Dm0644 "${ROOT_DIR}/assets/sff-mark.svg" \
  "${APPDIR}/usr/share/icons/hicolor/scalable/apps/io.github.jrixalo.sff.svg"

cp "${ROOT_DIR}/packaging/io.github.jrixalo.sff.desktop" "${APPDIR}/io.github.jrixalo.sff.desktop"
icon_converted=0
if command -v rsvg-convert >/dev/null 2>&1; then
  if rsvg-convert -w 256 -h 256 "${ROOT_DIR}/assets/sff-mark.svg" -o "${APPDIR}/io.github.jrixalo.sff.png"; then
    icon_converted=1
  fi
fi
if [[ "${icon_converted}" -eq 0 ]] && python3 -c "import gi; gi.require_version('GdkPixbuf','2.0')" >/dev/null 2>&1; then
  if python3 -c "
import gi; gi.require_version('GdkPixbuf','2.0')
from gi.repository import GdkPixbuf
pb = GdkPixbuf.Pixbuf.new_from_file_at_scale('${ROOT_DIR}/assets/sff-mark.svg', 256, 256, True)
pb.savev('${APPDIR}/io.github.jrixalo.sff.png', 'png', [], [])
"; then
    icon_converted=1
  fi
fi
if [[ "${icon_converted}" -eq 0 ]]; then
  # No SVG rasterizer available: ship the SVG itself as .DirIcon.
  cp "${ROOT_DIR}/assets/sff-mark.svg" "${APPDIR}/.DirIcon"
else
  cp "${APPDIR}/io.github.jrixalo.sff.png" "${APPDIR}/.DirIcon"
fi
cp "${ROOT_DIR}/packaging/io.github.jrixalo.sff.metainfo.xml" \
  "${APPDIR}/usr/share/metainfo/io.github.jrixalo.sff.appdata.xml"

cat > "${APPDIR}/AppRun" <<'EOF'
#!/usr/bin/env sh
HERE="$(dirname "$(readlink -f "$0")")"
export PATH="${HERE}/usr/bin:${PATH}"
export XDG_DATA_DIRS="${HERE}/usr/share:${XDG_DATA_DIRS:-/usr/local/share:/usr/share}"
case "${1:-}" in
  cli|--cli)
    shift
    exec "${HERE}/usr/bin/sff" "$@"
    ;;
  *)
    exec "${HERE}/usr/bin/sff-gui" "$@"
    ;;
esac
EOF
chmod 0755 "${APPDIR}/AppRun"

TOOL_PATH="$(command -v appimagetool)"
TOOL_ARGS=()
# Only pass --appimage-extract-and-run when appimagetool itself is a Type-2 AppImage (magic "AI\x02" at offset 8).
if [[ "$(LC_ALL=C od -An -tx1 -j8 -N3 "${TOOL_PATH}" 2>/dev/null | tr -d ' \n')" == "414902" ]]; then
  TOOL_ARGS+=(--appimage-extract-and-run)
fi

ARCH="${ARCH}" "${TOOL_PATH}" "${TOOL_ARGS[@]}" "${APPDIR}" "${APPIMAGE}"
echo "Built ${APPIMAGE}"
