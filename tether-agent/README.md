# tether-agent

The native outbound endpoint agent for **Tether**.

`tether-agent` is compiled as a standalone executable template and stamped by `tether-server` with an embedded, server-signed identity trailer (`TTHCFG01`) containing:

- The server's TLS CA public key & Ed25519 trust anchor
- A unique per-device Ed25519 keypair and mTLS 1.3 certificate signed by the server's Key Group CA
- Primary and optional fallback server addresses

## Building

From the workspace root:

```bash
# Desktop / full features (remote desktop, input injection, clipboard, terminal, file manager)
cargo build --release -p tether-agent

# Headless / server-only build (no GUI capture/input dependencies)
cargo build --release -p tether-agent --no-default-features
```

See the root [README.md](../README.md) for deployment, persistence, and multi-OS build details.
