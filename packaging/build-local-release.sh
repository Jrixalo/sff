#!/usr/bin/env bash
set -euo pipefail

# Build SFF release artifacts locally on the host machine into SFF_DIST_DIR (default ~/.cache/sff-dist).
# Supports both rustup and non-rustup (system Rust) environments and custom CARGO_TARGET_DIR.
# Builds whatever tools are available:
#   - Static musl sff CLI tarball (x86_64-unknown-linux-musl)
#   - Native sff + sff-gui release binaries
#   - AppImage (if appimagetool is installed)
#   - Fedora RPM (if rpmbuild is installed)
#   - Flatpak bundle (if flatpak-builder + org.gnome.Sdk//50 are installed)
#   - SHA256SUMS.txt

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CACHE_BASE="${XDG_CACHE_HOME:-${HOME}/.cache}"
OUT_DIR="${1:-${SFF_DIST_DIR:-${CACHE_BASE}/sff-dist}}"
BUILD_DIR="${SFF_BUILD_DIR:-${CACHE_BASE}/sff-build}"
VERSION="$(awk -F'"' '/^version =/{print $2; exit}' "${ROOT_DIR}/crates/sff-cli/Cargo.toml")"
JOBS="$(nproc)"

# Keep ~/.local/bin ahead of ~/.cargo/bin so host SFF-scoped wrappers work,
# and only add ~/.cargo/bin as a fallback for non-system Rust installs.
case ":${PATH}:" in
  *":${HOME}/.local/bin:"*) ;;
  *) [[ -d "${HOME}/.local/bin" ]] && export PATH="${HOME}/.local/bin:${PATH}" ;;
esac
case ":${PATH}:" in
  *":${HOME}/.cargo/bin:"*) ;;
  *) [[ -d "${HOME}/.cargo/bin" ]] && export PATH="${PATH}:${HOME}/.cargo/bin" ;;
esac
if command -v rustup >/dev/null 2>&1; then
  export RUSTUP_HOME="${RUSTUP_HOME:-${HOME}/.rustup}"
fi
export CARGO_HOME="${CARGO_HOME:-${HOME}/.cargo}"
export CARGO_BUILD_JOBS="${JOBS}"
export MAKEFLAGS="-j${JOBS}"
export CMAKE_BUILD_PARALLEL_LEVEL="${JOBS}"
cd "${ROOT_DIR}"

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
    printf '%s\n' "${CACHE_BASE}/sff-target"
  fi
}

TARGET_DIR="$(resolve_target_dir)"
export CARGO_TARGET_DIR="${TARGET_DIR}"

rm -rf "${OUT_DIR}"
mkdir -p "${OUT_DIR}" "${BUILD_DIR}"

log() { printf '\033[1;31m==>\033[0m %s\n' "$*"; }

# 1. Native release binaries (also used by AppImage)
log "Building native release binaries (sff, sff-gui v${VERSION}) in ${TARGET_DIR}..."
cargo build --release --locked -p sff-cli -p sff-gui

# 2. Static musl sff CLI tarball
has_musl_target=0
if command -v rustup >/dev/null 2>&1; then
  if rustup target list --installed 2>/dev/null | grep -qx 'x86_64-unknown-linux-musl'; then
    has_musl_target=1
  fi
elif command -v rustc >/dev/null 2>&1; then
  musl_libdir="$(rustc --print target-libdir --target x86_64-unknown-linux-musl 2>/dev/null || true)"
  if [[ -n "${musl_libdir}" && -d "${musl_libdir}" ]]; then
    has_musl_target=1
  fi
fi

if command -v musl-gcc >/dev/null 2>&1 && [[ "${has_musl_target}" -eq 1 ]]; then
  log "Building static musl CLI (x86_64-unknown-linux-musl)..."
  CC_x86_64_unknown_linux_musl=musl-gcc \
  CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc \
    cargo build --release --locked -p sff-cli --target x86_64-unknown-linux-musl
  stage="$(mktemp -d)"
  cp "${TARGET_DIR}/x86_64-unknown-linux-musl/release/sff" "${stage}/sff"
  strip "${stage}/sff" || true
  tar -C "${stage}" -czf "${OUT_DIR}/sff-x86_64-unknown-linux-musl.tar.gz" sff
  rm -rf "${stage}"
else
  log "Skipping static musl CLI (musl-gcc or x86_64-unknown-linux-musl target missing)"
fi

# 3. AppImage
if command -v appimagetool >/dev/null 2>&1; then
  log "Building AppImage (SFF-${VERSION}-x86_64.AppImage)..."
  SFF_VERSION="${VERSION}" SFF_BUILD_DIR="${BUILD_DIR}" CARGO_TARGET_DIR="${TARGET_DIR}" \
    "${ROOT_DIR}/packaging/build-appimage.sh" "${OUT_DIR}"
else
  log "Skipping AppImage (appimagetool missing)"
fi

# 4. Fedora RPM (vendored offline build)
if command -v rpmbuild >/dev/null 2>&1; then
  log "Building Fedora RPM (sff-${VERSION}, offline vendored)..."
  rpm_top="$(mktemp -d -t sff-rpm.XXXXXX)"
  mkdir -p "${rpm_top}"/{BUILD,BUILDROOT,RPMS,SOURCES,SPECS,SRPMS}
  git archive --format=tar.gz --prefix="sff-${VERSION}/" -o "${rpm_top}/SOURCES/v${VERSION}.tar.gz" HEAD
  vendor_stage="$(mktemp -d -t sff-vendor.XXXXXX)"
  cargo vendor --locked "${vendor_stage}/vendor" >/dev/null
  tar -C "${vendor_stage}" -czf "${rpm_top}/SOURCES/sff-${VERSION}-vendor.tar.gz" vendor
  rm -rf "${vendor_stage}"
  cp "${ROOT_DIR}/packaging/sff.spec" "${rpm_top}/SPECS/sff.spec"
  rpm_flags=(--with vendor)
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
  fp_tmp="${BUILD_DIR}/flatpak-build"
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
