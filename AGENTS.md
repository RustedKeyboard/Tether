# Tether — Agent Instructions

## Source of Truth (Ignore Stale Copies)
- **Server entrypoint:** `src/main.rs` (binary `tether-server`, defined in `Cargo.toml`).
- **Web UI assets:** `assets/dashboard.html`, `assets/devices.html`, `assets/info.html`, `assets/settings.html`, `assets/terminal.html`, `assets/session.html`, `assets/login.html`, `assets/theme.js` (embedded into `src/main.rs` via `include_str!`).
- **Agent workspace:** `tether-agent/` (native desktop/server agent), `tether-common/` (shared crypto & wire protocol), `tether-android-core/` (Android Rust JNI core), `tether-android/` (Kotlin Android companion app).
- **Ignore:** `src_backup/`, root scratch HTML files (`current_dashboard.html`, `dashboard_view.html`, `serve_this.html`), and historical `*_SUMMARY.md` / `CHROME_FIX_GUIDE.txt` reports. Do not read them as truth and do not create new summary/guide files or duplicate source/HTML files.

## Rebuild Sequence (Windows)
Always run in this exact order before testing:
1. Stop any running binary:
   `Stop-Process -Name tether-server -Force -ErrorAction SilentlyContinue`
2. Syntax-check `<script>` blocks in any edited `assets/*.html` with `node --check`.
3. Run tests and build release:
   `cargo test --workspace`
   `cargo build --release`
4. Verify exit code `0` and confirm `target/release/tether-server.exe` has a fresh `LastWriteTime`.

## Required Smoke & Browser Verification
`curl` alone is NOT sufficient verification for web UI or HTTP server changes. After starting `target/release/tether-server.exe` (binds `127.0.0.1:8443` by default):
1. **HTTP framing & concurrency check:** send a request with browser-sized (>500 B) headers while holding a concurrent idle TCP socket open to `127.0.0.1:8443`, and confirm fast `200 OK` without hanging or truncation.
2. **Real browser check (`browser_exec`):** use the `verify-web-ui` skill to open `https://127.0.0.1:8443/` in headless Chromium with a console/error hook installed before navigation, assert **0 console/uncaught errors**, click every tab/button you changed, and confirm the visible DOM state updates.

## Engineering Rules
- Reproduce the exact failure first and verify your fix against the same check.
- Assume bugs are in our code first; never blame Chrome flags, HSTS, OS networking, or stdlib without packet/log/repro proof.
- Prefer vetted crates over hand-rolled HTTP, WebSocket, JSON, or crypto/auth parsers when adding or refactoring server functionality.
- No stubs, placeholders, or `todo!()` in production paths.
