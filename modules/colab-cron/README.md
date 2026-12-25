# `colab-cron` — Self-Hosted Multi-Google Colab CI/CD, GitHub Runner & Cron Orchestrator (`v1.18.6`)

Native Rust Toolcase Gateway module (`v1.18.6`) that schedules cronjobs, provisions multi-account Google Colab GPU/CPU runtimes, links self-hosted GitHub Actions runners (Organization & Repository scopes), and executes full DAG + matrix CI/CD pipelines with automatic heartbeat failover, session TTL draining, standalone `--daemon` 24/7 keep-alive supervision, zero-copy secret redaction, standalone Streamable HTTP MCP (`v1.17.8+`), and an interactive zero-CDN dashboard (`/custom/colab-cron/ui`).

---

## 1. Clean Architecture & Source Layout

```text
modules/colab-cron/src/
├── domain/          # Pure business rules (0 I/O, 0 framework deps)
│   ├── cron.rs      # 5/6-field cron + @daily/@hourly/@every parser & UTC calendar math
│   ├── ids.rs       # Type-driven newtypes (WorkerId, PipelineId, CronJobId, RunId, SecretName, EmailAddress)
│   ├── pipeline.rs  # DAG cycle validator (Kahn's topo sort) & matrix Cartesian expander
│   ├── run.rs       # CronJob, PipelineRun, JobExecution, zero-copy Cow secret redaction
│   ├── url_guard.rs # SSRF protection, Git branch/commit SHA & relative path guards
│   └── worker.rs    # Multi-Colab fleet entities, GPU tiers, TTL drain, exponential cooldown
├── ports/           # Outbound & inbound boundary traits + redacted PublicClusterConfig
├── service/         # Scheduler tick, runtime provisioner, GitHub runner linker, OAuth & .ipynb generator
├── storage/         # SQLite WAL (`gateway.db` `mod_colab_cron__*`) + atomic JSON snapshot + artifact store
├── transport/       # HTTP/1.1 listener (127.0.0.1:3190), ureq push/keepalive clients, constant-time HMAC-SHA256
├── handlers/        # stdio-stream & HTTP routes + standalone Streamable HTTP `/mcp` & `/mcp/sse`
├── mcp/             # 37 MCP tools loaded from declarative `module.json` schemas (`OnceLock`)
└── ui/              # Zero-CDN XSS-hardened dashboard with active template preview & booting slot telemetry (`v1.18.6`)
```

---

## 2. Multi-Google Colab Fleet, OAuth Provisioning & GitHub Actions Runner Templates

1. **Pull-Agent Mode (`pull_agent`, default — works behind Google NAT with zero open ports)**:
   - Expose `/custom/colab-cron` (or `--http-port 3190`) via Cloudflare Tunnel with `worker_registration_token` and `admin_api_token`.
   - Launch `GET /custom/colab-cron/notebooks/colab-worker.ipynb` or the 1-line `bootstrap.py` command across multiple Google Colab accounts.
   - Runtimes auto-probe hardware (`CPU`, `T4`, `L4`, `V100`, `A100`, `TPU_V2`), optionally mount Google Drive build caches, poll `/jobs/poll`, mask secrets, and drain gracefully ahead of Colab's 12-hour session ceiling.
2. **Multi-Account Google OAuth & Colab CLI Profile Provisioning**:
   - Manage Google accounts (`upsert_colab_account`, `start_google_oauth_login`, `import_colab_cli_profiles`, `refresh_colab_account_token`) and provision Colab runtimes programmatically (`provision_colab_runtime`, `list_colab_runtimes`, `delete_colab_runtime`).
3. **Self-Hosted GitHub Actions Runner Templates, Standalone `--daemon` & Zero-Python 24/7 Watchdog (`v1.18.5+`)**:
   - Link Organization-level or Repository-level GitHub Actions runners (`upsert_github_link`, `list_github_links`, `delete_github_link`) up to **32 parallel workers per target** (`MAX_TARGET_RUNNERS = 32`) with 1-click dashboard presets (`org_cpu`, `rust_cpu`, `android_cpu`, `gpu_t4`) and pipeline presets (`rust_ci`, `gpu_ml`).
   - `v1.18.5` adds standalone persistent **`--daemon` (`COLAB_CRON_DAEMON=1`)** supervision (so the 60s Colab tunnel keep-alive and 24/7 runner watchdog continue uninterrupted across `toolcase-gateway` restarts while `stdio-stream` workers yield background ticks automatically via `colab-cron-daemon.heartbeat`) and **`live_counts.booting`** enrichment (`⏳ N/M booting` / `K/M live · +N booting` badges during the `./config.sh` GitHub registration window, auto-promoting to `Healthy (M/M online)` once all slots register), building on `v1.18.4`'s Zero-Python `/tun/m/assignments` cleanup and `< 2ms` Healthy Watchdog Fast-Path.
4. **Push-Tunnel Mode (`push_tunnel`) & Heartbeat Failover**:
   - Supports direct HTTPS worker endpoints (`gpu_priority`, `round_robin`, `least_loaded`, `failover_priority`) and automatic job re-queueing whenever a notebook exceeds `heartbeat_timeout_secs` (default `90s`).

---

## 3. Cron Expressions & Overlap Policies

- **5-field & 6-field (seconds)**: `*/15 * * * *`, `0 2 * * MON-FRI`, `15 30 14 * * MON-FRI`
- **Macros & Intervals**: `@hourly`, `@daily`, `@weekly`, `@monthly`, `@yearly`, `@every 30s`, `@every 10m`, `@every 2h`
- **Overlap Policies**: `skip_if_running` (default), `allow`, `cancel_previous`, `queue`

---

## 4. Separate Isolated Per-Module MCP Server (`toolcase-gateway v0.17.0+` / `v0.18.1+`)

`colab-cron` (`v1.18.6`) exposes its own **isolated, zero-leakage MCP control plane** (`serverInfo.name = "toolcase-gateway/colab-cron"`) compliant with MCP specifications **`2024-11-05`**, **`2025-03-26`**, **`2025-06-18`**, and **`2025-11-25`** (JSON-RPC 2.0 single & batch requests, `202 Accepted` notifications, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`).

| Transport Mode | Endpoint / Command | Tool Naming & Isolation |
| :--- | :--- | :--- |
| **Isolated Streamable HTTP (Recommended)** | `POST /mcp/colab-cron` (`DELETE /mcp/colab-cron` -> `204`) | **Unprefixed** tools; zero `gateway_*` admin or sibling module leakage |
| **Isolated Legacy SSE** | `GET /mcp/colab-cron/sse` + `POST /mcp/colab-cron/messages?sessionId=<uuid>` | **Unprefixed**; SSE `sessionId` bound strictly to `colab-cron` (`403` on cross-scope reuse) |
| **Headerless Web-Client Path-Token** | `POST /mcp/colab-cron/t/<TOKEN>` and `GET /mcp/colab-cron/t/<TOKEN>/sse` | **Unprefixed**; path token redacted as `/t/[MASKED]` in gateway access logs |
| **Direct Standalone Module MCP** | `POST /custom/colab-cron/mcp` | **Unprefixed**; handled directly by the `colab-cron` process |
| **Local IDE `stdio` CLI** | `toolcase-gateway --mcp --module colab-cron` | **Unprefixed** JSON-RPC 2.0 over `stdin`/`stdout` |
| **Global Aggregated Gateway MCP** | `POST /mcp` and `GET /mcp/sse` | **Prefixed** as `colab-cron__<tool_name>` alongside other enabled modules |

### Scoped Authentication & Security Controls

- **Least-Privilege Module Token**: Issue a token restricted exclusively to `colab-cron` via `GW_MCP_KEY_COLAB_CRON=<secret>` or `GW_MCP_MODULE_KEYS="colab-cron:<secret>"`. Verified in fixed-iteration constant time; using this token on global `/mcp`, `/api/v1/*`, or another module returns **`HTTP 403 Forbidden`**.
- **Direct Loopback vs. Reverse-Proxy Enforcement (`GW_TRUST_LOOPBACK=true`)**: Direct `127.0.0.1` / `::1` callers without reverse-proxy headers (`Cf-Connecting-Ip`, `Cf-Ray`, `X-Forwarded-For`, `Forwarded`) are trusted locally when `GW_TRUST_LOOPBACK=true`, while external / Cloudflare Tunnel callers must authenticate via `Authorization: Bearer <TOKEN>`, `X-API-Key: <TOKEN>`, or `/mcp/colab-cron/t/<TOKEN>`.
- **DNS-Rebinding & Argument Guards**: Browser `Origin` headers must match loopback or `GW_MCP_ALLOWED_ORIGINS` (`403` otherwise), unsupported `MCP-Protocol-Version` headers return `400`, and all `tools/call` payloads enforce JSON Schema + recursive NUL-byte (`\0`) rejection (`-32602`).

```json
{
  "mcpServers": {
    "colab-cron": {
      "type": "streamable-http",
      "url": "https://gateway.genrostore.com/mcp/colab-cron",
      "headers": {
        "Authorization": "Bearer <GW_MCP_KEY_COLAB_CRON>"
      }
    }
  }
}
```

### Complete 37-Tool MCP Catalog

| Unprefixed Tool (`/mcp/colab-cron`) | Required Args | Key Optional Parameters | Description |
| :--- | :--- | :--- | :--- |
| `create_task` | *(none)* | `title`, `command`, `pipeline_id`, `required_gpu`, `run_immediately` | Create a new Colab task in the module's SQLite 'task' table (mod_colab_cron__task) running an ad-hoc shell/Python command or triggering a pipeline_id. |
| `list_tasks` | *(none)* | `status`, `limit` | List tasks from the SQLite 'task' table (mod_colab_cron__task) with optional status filter and limit. |
| `get_task` | `id` | *(none)* | Retrieve a single Colab task by ID from the SQLite 'task' table. |
| `update_task_status` | `id` | `status`, `title`, `command`, `required_gpu`, `result_text`, `error_message` | Update a Colab task's status, title, command, GPU requirement, or output fields. |
| `delete_task` | `id` | *(none)* | Delete a Colab task by ID from the SQLite 'task' table. |
| `run_task` | `id` | *(none)* | Dispatch a pending/failed Colab task by ID onto the Google Colab worker fleet and track its PipelineRun. |
| `register_worker` | `id`, `name` | `account_label`, `gpu_type`, `transport_mode`, `endpoint_url`, `labels`, `max_concurrent_jobs`, `max_session_secs` | Register or update a Google Colab worker node (pull_agent or push_tunnel) with GPU type, labels, and session TTL. |
| `list_workers` | *(none)* | *(none)* | List all registered Google Colab workers with live health, active jobs, cooldown, and session remaining time. |
| `remove_worker` | `worker_id` | *(none)* | Remove a Google Colab worker from the cluster. |
| `generate_colab_notebook` | `worker_id` | `account_label`, `orchestrator_url`, `labels`, `mount_drive_cache` | Generate a ready-to-import Google Colab .ipynb notebook and 1-line Python bootstrapper to join a Colab runtime to the CI/CD cluster. |
| `upsert_pipeline` | `id`, `name`, `jobs` | `repo_url`, `default_branch` | Create or update a self-hosted CI/CD pipeline with DAG jobs, needs dependencies, matrix strategy, and shell/checkout/cache steps. |
| `list_pipelines` | *(none)* | *(none)* | List all configured CI/CD pipelines. |
| `delete_pipeline` | `pipeline_id` | *(none)* | Delete a CI/CD pipeline by ID. |
| `trigger_pipeline` | `pipeline_id` | `branch`, `commit_sha`, `inputs` | Manually trigger a CI/CD pipeline run across the Colab worker fleet. |
| `upsert_cron_job` | `id`, `name`, `pipeline_id`, `schedule` | `enabled`, `overlap_policy`, `branch_override` | Create or update a cronjob schedule (5/6-field cron or @hourly/@daily/@every 5m) bound to a CI/CD pipeline. |
| `list_cron_jobs` | *(none)* | *(none)* | List all cronjobs with next scheduled UTC run timestamp and execution counts. |
| `toggle_cron_job` | `cron_id`, `enabled` | *(none)* | Enable or pause a cronjob schedule. |
| `evaluate_cron_schedule` | `expression` | `count` | Validate a cron expression and preview the next N scheduled UTC fire timestamps. |
| `list_runs` | *(none)* | `pipeline_id`, `status`, `limit` | List CI/CD pipeline execution runs, optionally filtered by pipeline_id or status. |
| `get_run_logs` | `run_id` | *(none)* | Retrieve full job graph status, assigned Colab workers, and secret-redacted logs for a pipeline run. |
| `cancel_run` | `run_id` | *(none)* | Cancel a pending or running pipeline run. |
| `dispatch_tick` | *(none)* | *(none)* | Advance the cron scheduler, DAG dependencies, and stale Colab worker failover immediately. |
| `set_secret` | `name`, `value` | *(none)* | Store or update a write-only CI/CD secret (automatically redacted from logs and API responses). |
| `list_secrets` | *(none)* | *(none)* | List stored CI/CD secret names and metadata (values are never returned). |
| `get_cluster_metrics` | *(none)* | *(none)* | Retrieve Colab cluster health, GPU slot capacity, cron trigger counters, and pipeline run metrics. |
| `upsert_colab_account` | `id` | `email`, `colab_profile`, `auth_mode`, `access_token`, `refresh_token`, `subscription_tier`, `preferred_gpu`, `enabled` | Register or update a logged-in Google Colab account (OAuth2 token for colaboratory.googleapis.com/v1beta or COLAB_PROFILE for google-colab-cli). |
| `list_colab_accounts` | *(none)* | *(none)* | List all configured multi-login Google Colab accounts (tokens are never exposed). |
| `delete_colab_account` | `account_id` | *(none)* | Delete a configured Google Colab account. |
| `provision_colab_runtime` | `account_id` | `gpu_type` | Programmatically provision a Colab runtime via the Google Colab API (v1beta/runtimes) or google-colab-cli (COLAB_PROFILE). |
| `list_colab_runtimes` | `account_id` | *(none)* | List active Colab runtimes for a logged-in Google Colab account via Colab API or Colab CLI. |
| `delete_colab_runtime` | `account_id`, `runtime_name` | *(none)* | Tear down a Colab runtime by resource name for a logged-in account. |
| `upsert_github_link` | `id`, `repo_full_name`, `pipeline_id`, `colab_account_ids` | `branch_filter`, `auto_provision_runtime`, `preferred_gpu`, `webhook_secret_name`, `enabled` | Link a GitHub repository (owner/repo) and CI pipeline to one or more logged-in Google Colab accounts with optional auto-provisioning. |
| `list_github_links` | *(none)* | *(none)* | List all configured GitHub self-hosted repo <-> Google Colab account links. |
| `delete_github_link` | `link_id` | *(none)* | Delete a GitHub repo <-> Colab account link. |
| `start_google_oauth_login` | `account_id` | `redirect_uri`, `preferred_gpu` | Start an interactive Google OAuth2 PKCE login flow (select_account) for adding a multi-account Colab login. |
| `import_colab_cli_profiles` | *(none)* | *(none)* | Scan local google-colab-cli profile directories (~/.config/colab-cli/profiles/) and import logged-in accounts. |
| `refresh_colab_account_token` | `account_id` | *(none)* | Refresh an account's Google OAuth2 access_token using its stored refresh_token. |

---

## 5. Build, Static Binary Packaging & Verification

```bash
cd modules/colab-cron
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-features

# Build static ARM64 musl release binary
cargo build --release --locked --target aarch64-unknown-linux-musl
install -m 755 target/aarch64-unknown-linux-musl/release/colab-cron ./colab-cron
```
