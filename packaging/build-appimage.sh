#!/usr/bin/env bash
set -euo pipefail

# Build an SFF AppImage from release binaries in target/release/.
# Requires appimagetool in PATH (https://github.com/AppImage/appimagetool).

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${1:-${ROOT_DIR}/dist}"
VERSION="${SFF_VERSION:-0.7.0}"
ARCH="${SFF_ARCH:-$(uname -m)}"
APPDIR="${ROOT_DIR}/target/SFF.AppDir"
APPIMAGE="${OUT_DIR}/SFF-${VERSION}-${ARCH}.AppImage"

for bin in sff sff-gui; do
  if [[ ! -x "${ROOT_DIR}/target/release/${bin}" ]]; then
    echo "Missing ${ROOT_DIR}/target/release/${bin}; run: cargo build --release -p sff-cli -p sff-gui" >&2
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

install -Dm0755 "${ROOT_DIR}/target/release/sff" "${APPDIR}/usr/bin/sff"
install -Dm0755 "${ROOT_DIR}/target/release/sff-gui" "${APPDIR}/usr/bin/sff-gui"
install -Dm0644 "${ROOT_DIR}/packaging/io.github.jrixalo.sff.desktop" \
  "${APPDIR}/usr/share/applications/io.github.jrixalo.sff.desktop"
install -Dm0644 "${ROOT_DIR}/packaging/io.github.jrixalo.sff.metainfo.xml" \
  "${APPDIR}/usr/share/metainfo/io.github.jrixalo.sff.metainfo.xml"
install -Dm0644 "${ROOT_DIR}/assets/sff-mark.svg" \
  "${APPDIR}/usr/share/icons/hicolor/scalable/apps/io.github.jrixalo.sff.svg"

cp "${ROOT_DIR}/packaging/io.github.jrixalo.sff.desktop" "${APPDIR}/io.github.jrixalo.sff.desktop"
if command -v rsvg-convert >/dev/null 2>&1; then
  rsvg-convert -w 256 -h 256 "${ROOT_DIR}/assets/sff-mark.svg" -o "${APPDIR}/io.github.jrixalo.sff.png"
elif python3 -c "import gi; gi.require_version('GdkPixbuf','2.0')" >/dev/null 2>&1; then
  python3 -c "
import gi; gi.require_version('GdkPixbuf','2.0')
from gi.repository import GdkPixbuf
pb = GdkPixbuf.Pixbuf.new_from_file_at_scale('${ROOT_DIR}/assets/sff-mark.svg', 256, 256, True)
pb.savev('${APPDIR}/io.github.jrixalo.sff.png', 'png', [], [])
"
else
  cp "${ROOT_DIR}/assets/sff-mark.svg" "${APPDIR}/io.github.jrixalo.sff.svg"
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

ARCH="${ARCH}" appimagetool --appimage-extract-and-run "${APPDIR}" "${APPIMAGE}"
echo "Built ${APPIMAGE}"
