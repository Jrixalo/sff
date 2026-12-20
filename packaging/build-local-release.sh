#!/usr/bin/env bash
set -euo pipefail

# Build SFF release artifacts locally on the host machine into ./dist/.
# Builds whatever tools are available:
#   - Static musl sff CLI tarball (x86_64-unknown-linux-musl)
#   - Native sff + sff-gui release binaries
#   - AppImage (if appimagetool is installed)
#   - Fedora RPM (if rpmbuild is installed)
#   - Flatpak bundle (if flatpak-builder + org.gnome.Sdk//50 are installed)
#   - SHA256SUMS.txt

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${1:-${ROOT_DIR}/dist}"
VERSION="$(awk -F'"' '/^version =/{print $2; exit}' "${ROOT_DIR}/crates/sff-cli/Cargo.toml")"
JOBS="$(nproc)"

export PATH="${HOME}/.cargo/bin:${HOME}/.local/bin:${PATH}"
export RUSTUP_HOME="${RUSTUP_HOME:-${HOME}/.rustup}"
export CARGO_HOME="${CARGO_HOME:-${HOME}/.cargo}"
export CARGO_BUILD_JOBS="${JOBS}"
export MAKEFLAGS="-j${JOBS}"
export CMAKE_BUILD_PARALLEL_LEVEL="${JOBS}"
cd "${ROOT_DIR}"

rm -rf "${OUT_DIR}"
mkdir -p "${OUT_DIR}"

log() { printf '\033[1;31m==>\033[0m %s\n' "$*"; }

# 1. Native release binaries (also used by AppImage)
log "Building native release binaries (sff, sff-gui v${VERSION})..."
cargo build --release --locked -p sff-cli -p sff-gui

# 2. Static musl sff CLI tarball
installed_targets="$(rustup target list --installed || true)"
if command -v musl-gcc >/dev/null 2>&1 && grep -q 'x86_64-unknown-linux-musl' <<<"${installed_targets}"; then
  log "Building static musl CLI (x86_64-unknown-linux-musl)..."
  CC_x86_64_unknown_linux_musl=musl-gcc \
  CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc \
    cargo build --release --locked -p sff-cli --target x86_64-unknown-linux-musl
  stage="$(mktemp -d)"
  cp target/x86_64-unknown-linux-musl/release/sff "${stage}/sff"
  strip "${stage}/sff" || true
  tar -C "${stage}" -czf "${OUT_DIR}/sff-x86_64-unknown-linux-musl.tar.gz" sff
  rm -rf "${stage}"
else
  log "Skipping static musl CLI (musl-gcc or target missing)"
fi

# 3. AppImage
if command -v appimagetool >/dev/null 2>&1; then
  log "Building AppImage (SFF-${VERSION}-x86_64.AppImage)..."
  SFF_VERSION="${VERSION}" "${ROOT_DIR}/packaging/build-appimage.sh" "${OUT_DIR}"
else
  log "Skipping AppImage (appimagetool missing)"
fi

# 4. Fedora RPM
if command -v rpmbuild >/dev/null 2>&1; then
  log "Building Fedora RPM (sff-${VERSION})..."
  rpm_top="$(mktemp -d -t sff-rpm.XXXXXX)"
  mkdir -p "${rpm_top}"/{BUILD,BUILDROOT,RPMS,SOURCES,SPECS,SRPMS}
  git archive --format=tar.gz --prefix="sff-${VERSION}/" -o "${rpm_top}/SOURCES/v${VERSION}.tar.gz" HEAD
  cp "${ROOT_DIR}/packaging/sff.spec" "${rpm_top}/SPECS/sff.spec"
  rpm_flags=()
  if ! rpm -q cargo rust >/dev/null 2>&1; then
    # When using rustup instead of distro rust/cargo RPMs, skip RPM dep check.
    rpm_flags+=(--nodeps)
  fi
  rpmbuild "${rpm_flags[@]}" --define "_topdir ${rpm_top}" --define "debug_package %{nil}" -bb "${rpm_top}/SPECS/sff.spec"
  cp "${rpm_top}"/RPMS/*/*.rpm "${OUT_DIR}/"
  rm -rf "${rpm_top}"
else
  log "Skipping RPM (rpmbuild missing)"
fi

# 5. Flatpak bundle
if command -v flatpak-builder >/dev/null 2>&1 && flatpak info --user org.gnome.Sdk//50 >/dev/null 2>&1; then
  log "Building Flatpak bundle (io.github.jrixalo.sff.flatpak, -j${JOBS})..."
  fp_tmp="${ROOT_DIR}/target/flatpak-build"
  rm -rf "${fp_tmp}"
  mkdir -p "${fp_tmp}"
  flatpak-builder --user --force-clean --jobs="${JOBS}" \
    --state-dir="${fp_tmp}/state" \
    --repo="${fp_tmp}/repo" "${fp_tmp}/build" \
    "${ROOT_DIR}/packaging/io.github.jrixalo.sff.yml"
  flatpak build-bundle "${fp_tmp}/repo" "${OUT_DIR}/io.github.jrixalo.sff.flatpak" io.github.jrixalo.sff
  rm -rf "${fp_tmp}"
else
  log "Skipping Flatpak (flatpak-builder or org.gnome.Sdk//50 missing)"
fi

# 6. Checksums
log "Generating SHA256SUMS.txt..."
(cd "${OUT_DIR}" && sha256sum * > SHA256SUMS.txt)

log "Done! Artifacts in ${OUT_DIR}:"
ls -lh "${OUT_DIR}"
