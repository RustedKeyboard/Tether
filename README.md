<p align="left">
  <img src="assets/tether-logo.svg" alt="Tether" height="56" />
</p>

# Tether

A single-binary, zero-trust, Ed25519-pinned fleet control and remote desktop/terminal server and agent built in Rust with an embedded web dashboard.

## Quick Start

### Build (Windows)
```powershell
cargo build --release
.\target\release\tether-server.exe
```

### Build (Linux — Ubuntu / Debian)
Install desktop capture/input build libraries (needed for the desktop-capable Linux agent):
```bash
sudo apt-get update
sudo apt-get install -y pkg-config build-essential nasm \
  libxcb1-dev libxcb-randr0-dev libxcb-shm0-dev \
  libdbus-1-dev libxdo-dev libxkbcommon-dev

cargo build --release
./target/release/tether-server --bind-addr 127.0.0.1:8443 --agent-bind-addr 0.0.0.0:8444
```

To build a zero-X11 **headless Linux agent** (File Transfer + PTY Terminal only, for minimal Linux VPSs/servers):
```bash
cargo build --release -p tether-agent --no-default-features
```

### Cross-OS Agent Templates, Android APK & GitHub Actions Releases
Every push to `main` (and `v*` tags) runs `.github/workflows/build-release.yml`, which publishes **`tether-server` for 4 host platforms** (`tether-server-windows-x64.zip`, `tether-server-linux-x64.tar.gz`, `tether-server-linux-arm64.tar.gz`, and `tether-server-macos-arm64.tar.gz`) with **all 13 gzip-compressed agent templates embedded** (lazily decompressed on demand), plus **`tether-android-agent.apk`**:
- **Windows:** `windows-x64`, `windows-arm64`, `windows-x86` (Desktop + File Transfer + ConPTY + Scheduled Task)
- **macOS:** `macos-arm64` (Apple Silicon), `macos-x64` (Intel Mac) (Desktop + File Transfer + PTY + LaunchAgent)
- **Linux Desktop:** `linux-x64`, `linux-arm64` (X11/Wayland Desktop + File Transfer + PTY + systemd/XDG)
- **Linux Headless (glibc):** `linux-x64-headless`, `linux-arm64-headless` (File Transfer + PTY, zero X11 libs)
- **Linux Static (zero-glibc musl):** `linux-x64-musl`, `linux-arm64-musl`, `linux-armv7-musl` (Alpine, Docker, older Debian/CentOS/RHEL, Raspberry Pi 2/3/Zero/NAS; supports systemd, OpenRC, and `@reboot` cron)
- **BSD Servers:** `freebsd-x64` (TrueNAS CORE, OPNsense/pfSense, FreeBSD servers — File Transfer + PTY + `rc.d`/`service`)
- **Android Companion App (`tether-android-agent.apk`):** Built automatically for `arm64-v8a`, `armeabi-v7a`, and `x86_64` (Android 8.0+ / API 26–35) with Rust JNI mTLS 1.3 core, QR / `.tethercfg` Ed25519-signed enrollment, `MediaProjection` screen streaming, `AccessibilityService` remote touch/navigation, clipboard sync, file transfer, `/system/bin/sh` shell, and `BOOT_COMPLETED` auto-start.

For local single-OS builds, you can also drop extra prebuilt templates (raw or `.gz`) into `<data_dir>/templates/` or `<exe_dir>/templates/` (or pass `--client-templates-dir <DIR>`).

On Linux/FreeBSD targets, make downloaded agents executable before running:
```bash
chmod +x ./tether-agent-MyHost-xxxx-linux-x64-musl
./tether-agent-MyHost-xxxx-linux-x64-musl
```
On macOS targets, also clear Gatekeeper quarantine on downloaded binaries:
```bash
chmod +x ./tether-agent-MyHost-xxxx-macos-arm64
xattr -d com.apple.quarantine ./tether-agent-MyHost-xxxx-macos-arm64
./tether-agent-MyHost-xxxx-macos-arm64
```

## CLI Options
- `--bind-addr <ADDR>` - Address and port for the web dashboard **and single-port SNI-multiplexed mTLS agents** (default: `127.0.0.1:8443`, served over HTTPS by default — e.g. `0.0.0.0:443` lets browsers and pinned agents share TCP 443)
- `--agent-bind-addr <ADDR>` - Dedicated address and port for the mTLS 1.3 agent listener (default: `127.0.0.1:8444`, use `0.0.0.0:8444` for LAN/WAN agents)
- `--data-dir <DIR>` - Persistent storage directory for encrypted PKI Key Groups, auth store, audit log, and settings (default: `./data`)
- `--tls-cert <FILE>` / `--tls-key <FILE>` - Custom PEM TLS certificate and private key for HTTPS on the dashboard (defaults to auto-generated self-signed `<data_dir>/web_tls_{cert,key}.pem`; also hot-reloadable live via Settings or `POST /api/tls/upload`)
- `--acme-domain <DOMAIN>` / `--acme-email <EMAIL>` / `--acme-http-port <PORT>` / `--acme-staging` - Built-in RFC 8555 ACME (Let's Encrypt) HTTP-01 automatic HTTPS certificate issuance and live zero-downtime renewal
- `--no-tls` - Disable HTTPS on the dashboard (use plain HTTP, e.g. behind Caddy/Nginx or localhost testing)
- `TETHER_MASTER_KEY` (env var) - Optional passphrase or 64-char hex key used to encrypt `pki_store.json` and stored TOTP secrets (defaults to auto-generated `<data_dir>/master.key` with `0600` permissions)
- `--client-templates-dir <DIR>` - Optional directory containing additional OS agent templates (defaults to `<data_dir>/templates`)
- `--background` - Detach the Windows console window when running `tether-server` in the background (used automatically by persistence tasks)
- `service <install|uninstall|status>` - Install, remove, or check OS auto-start persistence for `tether-server` (Windows Logon Scheduled Task, macOS LaunchAgent/LaunchDaemon, or Linux `systemd` unit)
- `backup <export|restore>` - Export or restore a passphrase-encrypted `.tetherbak` server backup archive (supports `TETHER_BACKUP_PASSPHRASE` env var)
- `auth <reset-password|disable-2fa|revoke-sessions|status> [--user <NAME>]` - Local CLI account recovery utilities
- `keys <SUBCOMMAND>` - CLI management for Key Groups and generating/revoking paired agent binaries (`create-group`, `list-groups`, `delete-group`, `generate-client --target <13 targets> [--fallback-addr <HOST:PORT>] [--auto-persist]`, `list-clients`, `revoke-client`, `delete-client`)

### Agent CLI Options
- `--install` / `--uninstall` / `--status` - Install, remove, or check OS auto-start persistence for `tether-agent` (Windows hidden interactive Logon Scheduled Task, macOS LaunchAgent, Linux `systemd` / OpenRC / XDG autostart, or FreeBSD `rc.d` / `@reboot` cron)
- `--background` - Detach console window on Windows (used automatically by scheduled task launches)

## Features
- **Web Dashboard Security & Multi-User RBAC:** HTTPS TLS by default with built-in ACME (Let's Encrypt HTTP-01) & live certificate hot-reload, Argon2id multi-user accounts (`admin`, `operator`, `viewer`) with Key Group scoping, per-user TOTP 2FA + recovery codes, `HttpOnly; SameSite=Strict` session cookies, brute-force rate limiting, and SHA-256 hash-chained audit logging (`audit.jsonl`)
- **Single-Port 443 Multiplexing & Failover:** TLS SNI routing lets web dashboard browsers and pinned mTLS 1.3 agents share a single HTTPS port (e.g. TCP 443) for firewall traversal, with optional `fallback_server_addr` automatic endpoint failover baked into agent binaries
- **Encrypted-at-Rest PKI:** Server Key Groups (Ed25519 CA keypairs + granular permissions: `connect`, `heartbeat`, `inventory`, `desktop`, `files`, `terminal`) encrypted with ChaCha20-Poly1305 AEAD (`HKDF-SHA256`)
- **Cross-Platform Agent Stamping & Android Companion:** Instant standalone agent binary generation for **13 OS/arch targets** (Windows x64/ARM64/x86, macOS Apple Silicon/Intel, Linux Desktop/Headless/Static musl/ARMv7, FreeBSD x64) with gzip-compressed embedded templates (`TTHCFG01` trailers), plus an **Android companion APK** enrolled via Ed25519-signed QR codes / `.tethercfg` profiles
- **Strict Mutual TLS 1.3 Pinning:** Agents refuse any server except their issuing server/group; server refuses any agent it did not mint
- **Remote Control:** Dirty-Tile JPEG & H.264 WebCodecs Remote Desktop (with live monitor selector/refresh, bidirectional UTF-8 clipboard sync, type-paste helper, and expanded special-key shortcuts), Explorer-style File Transfer with SHA-256 verification, PTY/ConPTY Remote Terminal (`xterm.js`), and a **System** tab for Process Manager, Service Manager, and Power Controls (Lock / Reboot / Shut Down)
- **Live Telemetry & Webhook Alerts:** Real-time CPU, RAM, disk, and IP health bars on every Device Card with configurable offline grace period and threshold webhook alerts (Generic JSON, Discord, Slack)
- **Bulk Scripting & Jobs:** Saved PowerShell / CMD / Bash / sh script library with parallel execution across Key Groups or selected devices and persistent per-device stdout/stderr/exit-code logs
- **Signed Remote Agent Self-Update:** One-click or bulk over-the-mTLS agent binary upgrades with SHA-256 + Ed25519 signature verification, atomic swap/restart, and zero-downtime dual-cert promotion
- **Dashboard UX & Migration:** Live device JPEG screenshot grid with disk-backed thumbnail persistence, instant search + status/group/OS/tag filters, custom device tags & admin notes, customizable UI color schemes, and passphrase-encrypted Argon2id + ChaCha20-Poly1305 server backup & restore (`.tetherbak`)
- **OS Persistence:** One-click server auto-start toggle in Settings (plus `tether-server service`), optional auto-install on first run baked into paired agent binaries, live remote Enable/Disable Persistence toggles for online agents, and automatic persistence cleanup on key revocation

## License

Copyright (c) 2026 RustedKeyboard.

Tether is licensed under the **GNU Affero General Public License v3.0** (`AGPL-3.0-only`) — see [LICENSE](LICENSE) for the full text.

- You may freely use and modify Tether for **private use** without having to publish your changes.
- If you **distribute** modified versions or **offer a modified version as a network service** to others, you must make the corresponding source code available under the AGPL-3.0.

