# MCP Connect Gemini Web (`mcp-connect-gemini-web`)

Native Rust **MCP Streamable HTTP** (`2025-03-26` → `2025-11-25`) bridge wrapping **Antigravity CLI (`agy -p`)** for **Google Gemini Web Connected Apps** (`https://gemini.google.com/devmode`) and **Toolcase Gateway**.

Built as a zero-Python, Clean Architecture Rust replacement for [`giauphan-kingking/mcp-connect-gemini-web`](https://github.com/giauphan-kingking/mcp-connect-gemini-web/tree/main).

---

## Features

- **Dual Runtime Modes**:
  - **Toolcase Gateway (`stdio-stream`)**: Default mode when launched via `./run.sh`. Mounts under `/custom/mcp-connect-gemini-web` with embedded zero-CDN UI (`/ui`), `/health`, `/config`, `/settings`, Gateway MCP `/tools/list` + `/tools/call`, and Streamable HTTP `/mcp/<secret>`.
  - **Standalone HTTP Server (`--serve`)**: Drop-in replacement for `agy_mcp_server.py` listening on `127.0.0.1:8788` (configurable via `AGY_MCP_HOST` / `AGY_MCP_PORT` or `--host` / `--port`).
- **8 MCP Tools**:
  - `agy_server_status` (read-only): reports `agy --version`, `agy remote-control status`, top non-hidden directories under `AGY_ALLOWED_ROOT`, and `git status -sb`.
  - `agy_ask_readonly` (read-only): executes `agy -p ... --output-format json --mode plan` without modifying files.
  - `agy_run_task`: executes `agy -p ... --output-format json` in an allowed workspace, returning `conversation_id` for follow-ups.
  - `agy_cloudflare_tunnel`: inspects, starts, or stops the built-in local `cloudflared` HTTPS tunnel (Quick `*.trycloudflare.com` or Named Tunnel).
  - `agy_write_files`: writes up to 100 files (UTF-8 or base64) directly into a workspace inside `AGY_ALLOWED_ROOT` in a single MCP call (with `create_workdir`, `dry_run`, `executable`, traversal & protected-dir blocking).
  - `agy_run_command`: executes a single allowlist-approved dev command directly (no shell, no `;`/`|`/`&&`, max 180s timeout) in an allowed workspace (`cargo`, `git` safe subcommands incl. non-force `push`/`pull`/`checkout`/`worktree`/`tag`, `pytest`, `python3 -m pytest/unittest`, `npm`/`pnpm`/`yarn`, `go`, `gh` PR workflow without `--admin` plus `gh release view/list/create/edit` without `delete`, and standard inspection tools).
  - `agy_ssh_exec`: executes commands over non-interactive SSH (`BatchMode=yes`) on allowlisted host aliases configured via `AGY_SSH_ALLOWED_HOSTS` / `ssh_allowed_hosts` (blocks `sudo`, `rm -rf /`, force-push, and credential paths).
  - `agy_cleanup`: safely removes temp/release files inside `ALLOWED_ROOT` or `/tmp`, prunes stale git worktrees, runs `cargo clean`, atomically installs binaries without `Text file busy` (`ETXTBSY`), and optionally triggers a graceful bridge reload.
- **Built-In Local Cloudflare Tunnel (`cloudflared`)**:
  - Run `./mcp-connect-gemini-web --serve --cloudflare` (or click **Start Cloudflare Tunnel** in `/custom/mcp-connect-gemini-web/ui` or call `POST /cloudflare/start`) to automatically start the local HTTP server + `cloudflared` and get a ready-to-paste `https://<...>.trycloudflare.com/mcp/<SECRET>` URL for Gemini Web!
- **Security Hardening**:
  - Constant-time secret verification (`ring::constant_time`) for both `/mcp/<SECRET>` path tokens and `Authorization: Bearer <SECRET>`.
  - Unauthorized requests fail closed with `404 Not Found`.
  - Auto-generated 43-char URL-safe secret stored at `~/.config/agy-mcp-bridge/secret.key` with `0600` permissions; redacted as `/mcp/[REDACTED]` in logs.
  - Canonical `ALLOWED_ROOT` boundary enforcement preventing path traversal.
  - Strict slug (`^[A-Za-z0-9._:-]{1,80}$`) and effort (`low|medium|high|xhigh|max`) validation, enforced subprocess timeouts with child kill, and head+tail output truncation.
  - Bundled Antigravity CLI permissions policy in [`settings.json`](./settings.json).

---

## Quick Start (Standalone HTTP Mode)

```bash
# Build release binary
cd modules/mcp-connect-gemini-web
cargo build --release --locked
cp target/release/mcp-connect-gemini-web ./mcp-connect-gemini-web

# Start standalone MCP Streamable HTTP server + automatic local Cloudflare HTTPS tunnel
AGY_ALLOWED_ROOT=/home/ubuntu ./mcp-connect-gemini-web --serve --cloudflare
```

### Systemd User Service (`~/.config/systemd/user/agy-mcp-bridge.service`)

```ini
[Unit]
Description=Antigravity CLI MCP Bridge for Gemini Web (Native Rust)
After=network.target

[Service]
Type=simple
Environment=AGY_ALLOWED_ROOT=/home/ubuntu
Environment=AGY_DEFAULT_WORKDIR=/home/ubuntu/gateway-modules
Environment=AGY_MCP_PORT=8788
ExecStart=/home/ubuntu/gateway-modules/modules/mcp-connect-gemini-web/mcp-connect-gemini-web --serve
Restart=always
RestartSec=3

[Install]
WantedBy=default.target
```

Enable:
```bash
systemctl --user daemon-reload
systemctl --user enable --now agy-mcp-bridge.service
```

### Connect to Gemini Web (`gemini.google.com`)

1. Expose `127.0.0.1:8788` over HTTPS (Cloudflare Tunnel, Nginx, or Caddy; keep read timeout ≥ 300s).
2. Open `https://gemini.google.com/devmode` (or `Settings → Connected Apps → Add a custom app`).
3. Paste `https://<your-https-domain>/mcp/<SECRET_KEY_FROM_STARTUP_LOG>` (or `https://<gateway-domain>/custom/mcp-connect-gemini-web/mcp/<SECRET_KEY>`).

---

## Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `AGY_MCP_HOST` | `127.0.0.1` | Bind host for `--serve` mode |
| `AGY_MCP_PORT` | `8788` | Bind port for `--serve` mode |
| `AGY_BIN` | `PATH` or `~/.local/bin/agy` | Path to Antigravity CLI binary |
| `AGY_ALLOWED_ROOT` | `$HOME` | Canonical workspace root boundary |
| `AGY_DEFAULT_WORKDIR` | `$AGY_ALLOWED_ROOT/gateway-modules` | Default workspace directory |
| `AGY_MAX_OUTPUT_CHARS` | `24000` | Max characters before head+tail truncation |
| `AGY_TIMEOUT_SEC` | `240` | Default `agy -p` timeout in seconds |
| `AGY_MAX_TIMEOUT_SEC` | `600` | Maximum allowed timeout in seconds |
| `AGY_ALLOW_SKIP_PERMISSIONS` | `0` | Set to `1` to allow `auto_approve=true` |
| `AGY_MCP_SECRET` | auto-generated | Explicit secret token (overrides key file) |
| `AGY_MCP_KEY_FILE` | `~/.config/agy-mcp-bridge/secret.key` | Secret key file path (`0600`) |
| `AGY_CLOUDFLARED_BIN` | `PATH` or `/usr/local/bin/cloudflared` | Path to local `cloudflared` binary |
| `AGY_CLOUDFLARE_ENABLED` | `0` | Set to `1` to auto-start `cloudflared` in `--serve` mode |
| `AGY_CF_TUNNEL_TOKEN` | *(empty)* | Optional Cloudflare Named Tunnel token (empty = Quick Tunnel) |
| `AGY_CF_PUBLIC_HOSTNAME` | *(empty)* | Optional custom HTTPS hostname for Named Tunnel URL display |
| `AGY_SSH_ALLOWED_HOSTS` | *(empty)* | Comma-separated SSH host aliases from `~/.ssh/config` allowed for `agy_ssh_exec` |
