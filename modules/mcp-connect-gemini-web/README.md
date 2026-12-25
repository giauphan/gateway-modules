# MCP Connect Gemini Web (`mcp-connect-gemini-web` `v1.6.3`)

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
  - `agy_ssh_exec`: executes commands and optional guarded `scp` file staging (`upload_src` + `upload_dst`) over non-interactive SSH (`BatchMode=yes`) on allowlisted host aliases configured via `AGY_SSH_ALLOWED_HOSTS` / `ssh_allowed_hosts` (blocks `sudo`, `rm -rf /`, force-push, symlinks, and credential paths).
  - `agy_cleanup`: safely removes temp/release files inside `ALLOWED_ROOT` or `/tmp`, prunes stale git worktrees, runs `cargo clean`, atomically installs binaries without `Text file busy` (`ETXTBSY`), and live-reloads `config.json` (`ssh_allowed_hosts`) in-memory with zero downtime for standalone `nohup` `--serve` daemons (`AGY_SUPERVISED_DAEMON=1` triggers supervised process exit).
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
| `AGY_SSH_ALLOWED_HOSTS` | *(empty)* | Comma-separated SSH host aliases from `~/.ssh/config` allowed for `agy_ssh_exec` (unioned with `config.json`) |
| `AGY_SUPERVISED_DAEMON` | `0` | Set to `1` under `systemd` so `reload_bridge=true` triggers graceful process restart instead of in-memory reload |

---

## Separate Isolated Per-Module MCP Server (`toolcase-gateway v0.17.0+` / `v0.18.1+`)

`mcp-connect-gemini-web` (`v1.6.3`) exposes its own **isolated, zero-leakage MCP control plane** (`serverInfo.name = "toolcase-gateway/mcp-connect-gemini-web"`) compliant with MCP specifications **`2024-11-05`**, **`2025-03-26`**, **`2025-06-18`**, and **`2025-11-25`** (JSON-RPC 2.0 single & batch requests, `202 Accepted` notifications, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`).

| Transport Mode | Endpoint / Command | Tool Naming & Isolation |
| :--- | :--- | :--- |
| **Isolated Streamable HTTP (Recommended)** | `POST /mcp/mcp-connect-gemini-web` (`DELETE /mcp/mcp-connect-gemini-web` -> `204`) | **Unprefixed** tools; zero `gateway_*` admin or sibling module leakage |
| **Isolated Legacy SSE** | `GET /mcp/mcp-connect-gemini-web/sse` + `POST /mcp/mcp-connect-gemini-web/messages?sessionId=<uuid>` | **Unprefixed**; SSE `sessionId` bound strictly to `mcp-connect-gemini-web` (`403` on cross-scope reuse) |
| **Headerless Web-Client Path-Token** | `POST /mcp/mcp-connect-gemini-web/t/<TOKEN>` and `GET /mcp/mcp-connect-gemini-web/t/<TOKEN>/sse` | **Unprefixed**; path token redacted as `/t/[MASKED]` in gateway access logs |
| **Direct Standalone Module MCP** | `POST /custom/mcp-connect-gemini-web/mcp` | **Unprefixed**; handled directly by the `mcp-connect-gemini-web` process |
| **Local IDE `stdio` CLI** | `toolcase-gateway --mcp --module mcp-connect-gemini-web` | **Unprefixed** JSON-RPC 2.0 over `stdin`/`stdout` |
| **Global Aggregated Gateway MCP** | `POST /mcp` and `GET /mcp/sse` | **Prefixed** as `mcp-connect-gemini-web__<tool_name>` alongside other enabled modules |

### Scoped Authentication & Security Controls

- **Least-Privilege Module Token**: Issue a token restricted exclusively to `mcp-connect-gemini-web` via `GW_MCP_KEY_MCP_CONNECT_GEMINI_WEB=<secret>` or `GW_MCP_MODULE_KEYS="mcp-connect-gemini-web:<secret>"`. Verified in fixed-iteration constant time; using this token on global `/mcp`, `/api/v1/*`, or another module returns **`HTTP 403 Forbidden`**.
- **Direct Loopback vs. Reverse-Proxy Enforcement (`GW_TRUST_LOOPBACK=true`)**: Direct `127.0.0.1` / `::1` callers without reverse-proxy headers (`Cf-Connecting-Ip`, `Cf-Ray`, `X-Forwarded-For`, `Forwarded`) are trusted locally when `GW_TRUST_LOOPBACK=true`, while external / Cloudflare Tunnel callers must authenticate via `Authorization: Bearer <TOKEN>`, `X-API-Key: <TOKEN>`, or `/mcp/mcp-connect-gemini-web/t/<TOKEN>`.
- **DNS-Rebinding & Argument Guards**: Browser `Origin` headers must match loopback or `GW_MCP_ALLOWED_ORIGINS` (`403` otherwise), unsupported `MCP-Protocol-Version` headers return `400`, and all `tools/call` payloads enforce JSON Schema + recursive NUL-byte (`\0`) rejection (`-32602`).

```json
{
  "mcpServers": {
    "mcp-connect-gemini-web": {
      "type": "streamable-http",
      "url": "https://gateway.genrostore.com/mcp/mcp-connect-gemini-web",
      "headers": {
        "Authorization": "Bearer <GW_MCP_KEY_MCP_CONNECT_GEMINI_WEB>"
      }
    }
  }
}
```

### Complete 8-Tool MCP Catalog

| Unprefixed Tool (`/mcp/mcp-connect-gemini-web`) | Required Args | Key Optional Parameters | Description |
| :--- | :--- | :--- | :--- |
| `agy_server_status` | *(none)* | `workdir` | Checks Antigravity CLI version, remote-control daemon state, available project folders under the allowed root, and git status of a target workspace. |
| `agy_ask_readonly` | `prompt` | `workdir`, `conversation_id`, `model`, `effort`, `timeout_sec` | Runs Antigravity CLI (agy -p) in read-only 'plan' mode to analyze code, review diffs, debug logs, or design implementation plans without modifying files. |
| `agy_run_task` | `prompt` | `workdir`, `conversation_id`, `model`, `effort`, `auto_approve`, `timeout_sec` | Executes an agentic coding or shell task via `agy -p` inside a workspace on server-vps-compute. Returns the agent response and `conversation_id` for follow-ups. |
| `agy_cloudflare_tunnel` | *(none)* | `action`, `tunnel_token`, `public_hostname` | Manages the local Cloudflare Tunnel (cloudflared) exposing this MCP bridge over HTTPS for Gemini Web Connected Apps. |
| `agy_write_files` | `files` | `workdir`, `create_workdir`, `dry_run` | Writes one or more files (up to 100 per call, UTF-8 text or base64) directly into a workspace inside ALLOWED_ROOT, creating subdirectories automatically. Ideal for pushing a generated codebase folder from Gemini Web before building/testing with agy_run_task. |
| `agy_run_command` | `command` | `workdir`, `timeout_sec` | Executes a single allowlist-approved dev command directly (no shell, no chaining/pipes) inside an allowed VPS workspace with enforced timeout (max 180s). Includes safe non-force git push/pull/checkout/worktree, gh pr create/merge, and gh release view/list/create/edit (no delete). |
| `agy_ssh_exec` | `host` | `command`, `upload_src`, `upload_dst`, `timeout_sec` | Stages regular files inside `ALLOWED_ROOT` via `scp` (`upload_src` + `upload_dst`) and/or executes a command over non-interactive SSH (`BatchMode=yes`) on an allowlisted remote host alias configured in `~/.ssh/config`. |
| `agy_cleanup` | *(none)* | `workdir`, `dry_run`, `remove_paths`, `clean_tmp_artifacts`, `prune_worktrees`, `cargo_clean`, `atomic_install_binary`, `reload_bridge` | Safely cleans up temporary/release files inside ALLOWED_ROOT or /tmp, prunes stale git worktrees, runs cargo clean, atomically installs compiled binaries without 'Text file busy' (ETXTBSY), and live-reloads `config.json` with zero downtime. |
