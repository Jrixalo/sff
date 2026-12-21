%bcond_with vendor

Name:           sff
Version:        0.8.0
Release:        1%{?dist}
Summary:        Somewhat Fucking Fast — native serverless LAN file transfers
License:        Apache-2.0
URL:            https://github.com/Jrixalo/sff
Source0:        %{url}/archive/refs/tags/v%{version}.tar.gz
%if %{with vendor}
Source1:        sff-%{version}-vendor.tar.gz
%endif

BuildRequires:  cargo
BuildRequires:  rust >= 1.97.1
BuildRequires:  pkgconf-pkg-config
BuildRequires:  gtk4-devel >= 4.14
BuildRequires:  libadwaita-devel >= 1.5
BuildRequires:  glib2-devel
BuildRequires:  gcc

Recommends:     firewalld

%description
Somewhat Fucking Fast (SFF) is a native, cross-distro Linux LAN file transfer
application built in Rust with GTK4 and libadwaita on top of LocalSend's
Protocol v2.2 Rust core. Supports mTLS SHA-256 pinning, dual-stack IPv4/IPv6,
resumable .sff.part transfers, BLAKE3 verification, optional sff-v1 parallel
mode, instant text/clipboard sync, and built-in firewall diagnostics.

%prep
%autosetup -n sff-%{version}
%if %{with vendor}
tar -xzf %{SOURCE1}
%endif

%build
export CARGO_HOME="${PWD}/.cargo-home"
export CARGO_TARGET_DIR=target
CARGO_EXTRA_ARGS=""
if [ -d "${PWD}/vendor" ]; then
    mkdir -p "${CARGO_HOME}"
    cat > "${CARGO_HOME}/config.toml" <<'EOF'
[source.crates-io]
replace-with = "vendored-sources"

[source.vendored-sources]
directory = "vendor"
EOF
    CARGO_EXTRA_ARGS="--offline"
fi
cargo build --release --locked ${CARGO_EXTRA_ARGS} -p sff-cli -p sff-gui

%install
install -Dm0755 target/release/sff %{buildroot}%{_bindir}/sff
install -Dm0755 target/release/sff-gui %{buildroot}%{_bindir}/sff-gui
install -Dm0644 packaging/io.github.jrixalo.sff.desktop \
    %{buildroot}%{_datadir}/applications/io.github.jrixalo.sff.desktop
install -Dm0644 packaging/io.github.jrixalo.sff.metainfo.xml \
    %{buildroot}%{_datadir}/metainfo/io.github.jrixalo.sff.metainfo.xml
install -Dm0644 assets/sff-mark.svg \
    %{buildroot}%{_datadir}/icons/hicolor/scalable/apps/io.github.jrixalo.sff.svg
install -Dm0644 packaging/sff.service \
    %{buildroot}%{_datadir}/systemd/user/sff.service
sed -i 's|%h/.local/bin/sff|%{_bindir}/sff|g' %{buildroot}%{_datadir}/systemd/user/sff.service
install -Dm0644 packaging/sff-send.desktop \
    %{buildroot}%{_datadir}/kio/servicemenus/sff-send.desktop
# Nautilus only loads user scripts from ~/.local/share/nautilus/scripts/ (installed by `sff install-desktop`).
install -Dm0755 packaging/nautilus-send-with-sff.sh \
    %{buildroot}%{_datadir}/sff/nautilus-send-with-sff.sh

%files
%license LICENSE NOTICE
%doc README.md
%{_bindir}/sff
%{_bindir}/sff-gui
%{_datadir}/applications/io.github.jrixalo.sff.desktop
%{_datadir}/metainfo/io.github.jrixalo.sff.metainfo.xml
%{_datadir}/icons/hicolor/scalable/apps/io.github.jrixalo.sff.svg
%{_datadir}/systemd/user/sff.service
%{_datadir}/kio/servicemenus/sff-send.desktop
%{_datadir}/sff/nautilus-send-with-sff.sh

%changelog
* Tue Dec 22 2026 Jrixalo <365232036+Jrixalo@users.noreply.github.com> - 0.8.0-1
- Phase 3: resilient segmented directory engine with checkpoints, small-file batching, multi-worker transfers, telemetry, capability negotiation, and SafeDirFd hardening; Flathub screenshots and metainfo metadata
* Sun Dec 20 2026 Jrixalo <365232036+Jrixalo@users.noreply.github.com> - 0.7.0-1
- Add SHA-256 verified update checker & prompt, universal DE/distro auto-detection (Fedora, CachyOS, GNOME, KDE, COSMIC), file-arg preloading in sff-gui, persistent Settings tab, system info, redacted WARN/ERROR logging, and bug report preview
* Sun Dec 20 2026 Jrixalo <365232036+Jrixalo@users.noreply.github.com> - 0.6.0-1
- Milestone 5: GitHub Actions CI, release workflows, Flatpak/RPM/AppImage packaging, and clippy fixes
* Sun Dec 20 2026 Jrixalo <365232036+Jrixalo@users.noreply.github.com> - 0.5.0-1
- Milestone 4: sff-v1 fast mode, clipboard sync, Nautilus/Dolphin actions, and install-desktop
* Sun Dec 20 2026 Jrixalo <365232036+Jrixalo@users.noreply.github.com> - 0.4.0-1
- Milestone 3: Live GTK4/libadwaita GUI and persistent HistoryStore
* Sun Dec 20 2026 Jrixalo <365232036+Jrixalo@users.noreply.github.com> - 0.3.0-1
- Milestone 2: Resumable .sff.part engine, ConflictPolicy, trusted auto-accept, and telemetry
* Sun Dec 20 2026 Jrixalo <365232036+Jrixalo@users.noreply.github.com> - 0.2.0-1
- Milestone 1: Protocol v2.2 engine, TLS pinning, peer store, CLI, and warm frosted-glass visuals
* Sun Dec 20 2026 Jrixalo <365232036+Jrixalo@users.noreply.github.com> - 0.1.0-1
- Milestone 0: Initial clean SFF Rust workspace (sff-core, sff-cli, sff-gui)
