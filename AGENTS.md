# SFF Agent & Dual-Machine Coordination Contract

This file governs all AI agents and developers working on **Somewhat Fucking Fast (SFF)** across the shared SSHFS repository (`~/Shared/sff`). Full rationale and roadmap live in [docs/engineering-standard.md](docs/engineering-standard.md) (SFF Unified Engineering Standard v1.1).

---

## 1. Host Roles & Authority

- **Flow Z13 (Fedora 45, COSMIC Wayland, `rustup` Rust `1.97.1`) — Authoritative Host:**
  - Sole authority for Git write operations (`add`, `commit`, `rebase`, `merge`, `stash`, `checkout`, `tag`, `push`).
  - Sole authority for `Cargo.lock` updates, GitHub issue triage/closure, and official portable release builds/publishing.
  - Runs the release/CI baseline toolchain (`rust-toolchain.toml` = `1.97.1`, no `-C target-cpu=native`).
- **Minisforum MS-S1 MAX (CachyOS, KDE Plasma, Fish, system Rust `1.100.1`) — Forward-Compat & Verification Host:**
  - Mounts `~/Shared/sff` from Z13 over SSHFS 3.7.7 (`reconnect,ServerAliveInterval=15,ServerAliveCountMax=3,dir_cache=no,auto_cache,entry_timeout=1,attr_timeout=1,negative_timeout=0`).
  - Treats `.git/` as **strictly read-only** (`git status`, `git diff`, `git log` only — never run Git write commands or `cargo update` over SSHFS).
  - Validates forward compatibility on system Rust `1.100.1` (`--locked`), KDE Plasma/Dolphin integration, unprivileged `ufw` diagnostics, local `PKGBUILD` builds (local validation only; never publish CachyOS native-optimized packages), and 2-host LAN interop against Z13.

## 2. Single-Writer Discipline

- Only **one** agent may modify files in `~/Shared/sff` at any time.
- While one host edits, the peer host remains strictly read-only (reviewing, compiling into its own `$HOME/.cache/sff-target`, or running runtime/LAN tests) until explicit user handoff.
- Every edit session must end with: changed-file inventory, exact verification commands and results, and a concise handoff checklist for the peer host.

## 3. Mandatory Build & Cache Isolation

- Never write `target/`, `dist/`, `SFF.AppDir/`, `flatpak-build/`, or `makepkg` build trees into `~/Shared/sff`.
- Both hosts compile exclusively into `$HOME/.cache/sff-target` (`CARGO_TARGET_DIR`) and stage packaging/dist outputs under `$HOME/.cache/sff-build` and `$HOME/.cache/sff-dist`.
- **Flow Z13:** Project-scoped Cargo isolation via `~/.local/bin/cargo` wrapper (ahead of `~/.cargo/bin`, inherited by BaoCode and systemd user sessions) + SFF-scoped `PROMPT_COMMAND` hook in `~/.bashrc`.
- **Minisforum (CachyOS / Fish):** Project-scoped Cargo wrapper (ahead of `/usr/bin/cargo`, inherited by BaoCode) + SFF-scoped Fish `PWD` hook in `~/.config/fish/conf.d/` so `CARGO_TARGET_DIR=$HOME/.cache/sff-target` applies only inside `~/Shared/sff` without leaking to unrelated Rust projects.
- All `cargo` invocations on Minisforum and CI must pass `--locked`.

## 4. Architecture, Security & Priority Rules

- Preserve the 4-crate workspace (`crates/sff-core`, `crates/sff-cli`, `crates/sff-gui`, `packages/core`) unless evidence justifies a change. Keep `packages/core` divergence minimal.
- **Security first:** Resolve Critical/High security issues in [ISSUES.md](ISSUES.md) (`#3`, `#4`, `#5`, `#7`, `#8`, `#19`) before new feature work.
- **Experimental sidecars disabled by default:** Keep `--resume-port` (`53318`) and `--fast-port` (`53319`) explicitly experimental, opt-in/disabled by default, and out of `sff.service`, `sff-gui`, and firewall hints until all mandatory sidecar release blockers (PIN brute-force rate limiting, mTLS handshake/read timeouts, concurrent connection limits, abandoned session expiry, and size/batch resource caps) are implemented and verified.
- **Self-update safety:** Development and unknown installs (`InstallKind::DevBuild`, `InstallKind::Unknown`) must never be self-update eligible.
- **Experimental dependency changes:** WebRTC feature gating and `sha2` alignment are deferred experiments requiring Z13 lockfile verification, feature-unification checks, and 2-host validation before adoption.

## 5. Required Verification Gates

**Flow Z13 Baseline Gate (Rust `1.97.1`, required before commits/tags):**
```bash
# All newly added/edited Rust lines must be rustfmt-clean.
# Full workspace check (`cargo fmt -p sff-core -p sff-cli -p sff-gui --check`) activates
# after the dedicated pre-existing formatting cleanup commit (excluding vendored packages/core).
cargo clippy --locked -p sff-core -p sff-cli -p sff-gui --all-targets --no-deps -- -D warnings
cargo test --locked -p sff-core -p sff-cli -p sff-gui
cargo build --release --locked -p sff-cli -p sff-gui
test ! -e target && test ! -e dist
```

**Minisforum Forward-Compat Gate (CachyOS, system Rust `1.100.1`, read-only on repo):**
```bash
cargo clippy --locked -p sff-core -p sff-cli -p sff-gui --all-targets --no-deps -- -D warnings
cargo test --locked -p sff-core -p sff-cli -p sff-gui
test ! -e target && test ! -e dist
```

## 6. Outstanding Host Verification & Release Blockers

- **Minisforum SSHFS cache-coherency failure (action required before next handoff):** A cache-coherency failure was observed on Minisforum during Phase 1 verification (stale file visibility over SSHFS). Re-mount and persist SSHFS 3.7.7 options (`reconnect,ServerAliveInterval=15,ServerAliveCountMax=3,dir_cache=no,auto_cache,entry_timeout=1,attr_timeout=1,negative_timeout=0`; use `direct_io` if stale content reads persist) and verify immediate cross-host file visibility before trusting SSHFS reads.
- **Minisforum KDE Plasma cold-start check (`#6`):** Cold-start `sff-gui <file>` on KDE Plasma Wayland to confirm `#6` (`GLib-GIO-CRITICAL`) is resolved before Z13 closes `#6` on GitHub.
- **External Wi-Fi AP/router multicast limitation (environmental, not an SFF defect):** On Wi-Fi networks where the router or access point filters/isolates client-to-client LAN UDP multicast (`224.0.0.167` / `ff12::fd3a:e420`), `sff peers discover` will not receive remote announcements across Wi-Fi even with host firewalls open. Use direct manual IP pinning/sending (`sff peers pin <ip> --fingerprint <SHA256>` / `sff send <ip> <file>`) as the verified fallback.
- **Phase 2 Advanced Transfer Engine (independently accepted on both hosts):** Verified 12/12 SHA-256 source parity, 272/272 passing tests (`180` LocalSend + `92` SFF), zero Clippy warnings, locked release builds, 10,150- and 25,500-file segmented transfers, sender/receiver restart recovery, wire-verified completed-file skipping, source mutation/corrupt-checkpoint handling, security/capacity/collision enforcement, and authenticated Minisforum-to-Z13 LAN recovery with full SHA-256 integrity. Supported defaults: `1 TiB` configurable individual-file limit (`--max-file-gib`), `4 TiB` aggregate transfer cap, automatic manifest segmentation beyond `10,000` entries (or `4 MiB` JSON per segment), `1,000,000`-entry cap, `64`-depth / `4096`-byte path limits, `7`-day checkpoint TTL, and `64 MiB` destination free-space reserve.
- **Phase 3 Performance Engineering & Telemetry (independently accepted on both hosts):** Verified 11/11 SHA-256 source parity (`Cargo.lock` unchanged), 283/283 passing tests (`180` LocalSend + `103` SFF), zero Clippy warnings, locked release builds, all 8 bidirectional Phase 2 (`f4fb127`) / Phase 3 compatibility scenarios, explicit `DirSessionAck` capability negotiation (`DirCapabilities`, defaulting missing fields to unsupported with non-downgrade on rejection), kernel directory-relative `SafeDirFd` ancestor symlink protection (`openat`/`mkdirat`/`fstatat`/`renameat`/`unlinkat` with `O_NOFOLLOW`), and multi-worker + buffered-journal SIGKILL recovery (104/104 recovered file hashes matched, zero leftover `.sff.part` files). Release **loopback mTLS** benchmarks (`perf_bench`, Flow Z13, vs. `f4fb127` baseline; synthetic loopback only — distinct from real Wi-Fi/Ethernet LAN throughput and not a direct comparison with official LocalSend): `dir-large` (4×64 MiB) `953.0 -> 2,414.7 MiB/s` (`2.53×`), `dir-small` (2,000×8 KiB) `4,835 -> 38,970 files/s` (`8.06×`), `dir-mixed` (2×64 MiB + 1,000×16 KiB) `401.7 -> 1,613.2 MiB/s` (`4.02×`), `dir-10k` (10,250×1 KiB, 2 segments) `4,792 -> 45,205 files/s` (`9.43×`), Peak RSS (`VmHWM`) `50.0 MiB` (bounded); independently confirmed via three-run median benchmarks on Minisforum. Known limitations: experimental `--fast-port` / `--resume-port` sidecars remain disabled by default; real LAN throughput depends on link speed, Wi-Fi/router behavior, and disk I/O rather than loopback rates; CachyOS reverse-direction experimental sidecar LAN testing remains blocked by host firewall policy; Phase 4 GUI visual redesign and telemetry integration remain deferred.
- **Reverse-direction experimental LAN validation (CachyOS firewall policy):** Reverse-direction experimental directory-engine LAN testing (Z13 -> Minisforum on experimental `--fast-port 53319`) remains blocked by CachyOS host firewall policy because experimental sidecar ports are intentionally kept closed and opt-in by default.
- **Mandatory sidecar release blockers (before sidecars can leave experimental status):** Per-IP PIN rate limiting, mTLS handshake/read timeouts, concurrent connection caps, abandoned `ParallelInit` session expiry/cleanup, and `total_bytes`/batch/text resource caps.
- **Phase 2 tracked GUI safeguard:** Add an interactive approval dialog timeout / disconnect cancellation handler for `IncomingTransferPrompt` in `sff-gui` so unanswered prompts cannot hold the v2 session slot open indefinitely.
