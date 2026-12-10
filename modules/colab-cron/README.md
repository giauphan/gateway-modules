# `colab-cron` — Self-Hosted Multi-Google Colab CI/CD & Cronjob Orchestrator

Native Rust Toolcase Gateway module (`v1.2.1`) that schedules cronjobs and runs full DAG + matrix CI/CD pipelines across **multiple Google Colab runtimes** (free or Pro, across multiple Google accounts) with automatic heartbeat failover, session TTL draining, secret redaction, and a zero-CDN web dashboard.

---

## 1. Architecture (Clean Architecture & DDD)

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
├── service/         # Application use cases (scheduler tick, failover, timeout reaper, .ipynb gen)
├── storage/         # Atomic JSON snapshot + SQLite WAL storage + path-safe artifact store
├── transport/       # HTTP/1.1 listener (127.0.0.1:3190), ureq push client, constant-time HMAC-SHA256
├── handlers/        # Transport-aware interface adapters for stdio-stream & HTTP routes
├── mcp/             # 28+ MCP tools exposed as colab-cron__<tool>
└── ui/              # Zero-CDN XSS-hardened interactive dashboard (/custom/colab-cron/ui)
```

---

## 2. Multi-Google Colab Execution Modes

1. **Pull-Agent Mode (`pull_agent`, default — works behind Google NAT with zero open ports)**:
   - Expose your orchestrator via Toolcase Gateway (`/custom/colab-cron`) or `--http-host 127.0.0.1 --http-port 3190` behind Cloudflare Tunnel (`cloudflared tunnel --url http://127.0.0.1:3190`) or Ngrok with `worker_registration_token` and `admin_api_token` configured.
   - Open `GET /custom/colab-cron/notebooks/colab-worker.ipynb?worker_id=colab-t4-1&orchestrator_url=https://...` (or run the 1-line `!curl -sSL -H "X-Admin-Token: $COLAB_CRON_ADMIN_TOKEN" ".../bootstrap.py?worker_id=colab-t4-1" | python3 -` cell) in 1 or more Google Colab notebooks across different Google accounts.
   - Each Colab runtime auto-probes its GPU (`nvidia-smi` -> `T4`/`L4`/`V100`/`A100`/`CPU`), mounts optional Google Drive build cache (`/content/drive/MyDrive/colab-ci-cache`), polls `/jobs/poll`, executes `checkout` / `shell` / `cache_restore` / `cache_save` / `upload_artifact` steps without shell injection, masks secrets, and drains gracefully before Google Colab's 12-hour runtime limit.

2. **Push-Tunnel Mode (`push_tunnel`)**:
   - Register a Colab worker running a Cloudflare/Ngrok HTTPS endpoint with `transport_mode: "push_tunnel"`.
   - The orchestrator probes `/health` on each tick and pushes `POST /run` payloads directly according to `worker_selection_strategy` (`gpu_priority`, `round_robin`, `least_loaded`, `failover_priority`).

3. **Automatic Multi-Colab Failover & Timeout Reaping**:
   - If a Colab notebook disconnects, exceeds `heartbeat_timeout_secs` (default `90s`), or exceeds `timeout_secs`, the scheduler reaps the wedged job, releases worker capacity, and automatically re-queues the job for pickup by another healthy Colab worker.

---

## 3. Cron Expressions & Overlap Policies

- **5-field**: `*/15 * * * *`, `0 2 * * MON-FRI`, `30 8 1 JAN,JUL *`
- **6-field (seconds)**: `15 30 14 * * MON-FRI`
- **Macros & Intervals**: `@hourly`, `@daily`, `@weekly`, `@monthly`, `@yearly`, `@every 30s`, `@every 10m`, `@every 2h`
- **Overlap Policies**: `skip_if_running` (default), `allow`, `cancel_previous`, `queue`

---

## 4. Build, Verification & Running

```bash
# Strict lint & test suite
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-features

# Static release binary (musl)
cargo build --release --locked --target aarch64-unknown-linux-musl

# Run standalone or via Toolcase Gateway stdio-stream
./run.sh --http-host 127.0.0.1 --http-port 3190 --tick-interval 5
```
