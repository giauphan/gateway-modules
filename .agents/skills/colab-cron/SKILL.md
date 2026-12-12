---
name: colab-cron
description: >-
  Complete engineering, operations, and troubleshooting guide for the Rust native
  `modules/colab-cron` Toolcase Gateway module: Clean Architecture layout, 1-click
  Google Colab OAuth login, GitHub Actions self-hosted runners on Colab (single,
  batch, multi-repo, SQLite-persisted saved targets), headless `google-colab-cli`
  session boot/reuse, 24/7 PAT-backed keep-alive watchdog, and CI/musl build runbook.
---

# `colab-cron` Module Engineering & Operations Skill

Use this skill whenever developing, debugging, deploying, or operating `modules/colab-cron` in `giauphan/gateway-modules`.

---

## 1. Clean Architecture Layer Map

All dependencies point inward. Target **<= 450 lines** per `.rs` file (hard limit **800**). No `.unwrap()` in production paths, no silent `let _ =`, and no `proxy_url` / proxy-guard coupling (all outbound calls are direct).

| Layer | Path (`modules/colab-cron/src/`) | Responsibility |
| :--- | :--- | :--- |
| **Domain Core** | `domain/runner_target.rs`, `domain/colab_account.rs`, `domain/colab_tier.rs`, `domain/ids.rs`, `domain/task.rs`, `domain/worker.rs` | Entities, Newtypes, invariants (`SavedRunnerTarget`, `ColabAccount`, `GpuType`). Zero framework/transport deps. |
| **Ports & State** | `ports/mod.rs` | Inward/outward traits (`ColabApiPort`, `GitHubActionsPort`, `OAuthPort`, `ClusterStoragePort`) and `ClusterSnapshot` persisted in SQLite (`gateway.db`). |
| **Application** | `service/gh_runner_ops.rs`, `service/gh_runner_templates.rs`, `service/gh_runner_multi.rs`, `service/gh_runner_targets.rs`, `service/gh_runner_keepalive.rs`, `service/oauth_ops.rs`, `service/scheduler_ops.rs` | Use-case orchestration, pure script/notebook builders, SQLite CRUD, and 24/7 `tick()` watchdog. |
| **Adapters (HTTP/UI)** | `handlers/mod.rs`, `handlers/gh_runners.rs`, `handlers/gh_runner_targets.rs`, `ui/mod.rs`, `ui/scripts_gh_runner.rs`, `ui/scripts_render.rs` | Request routing, fail-closed validation, XSS-hardened zero-CDN dashboard UI. |
| **Infrastructure** | `transport/colab_cli_exec.rs`, `transport/colab_api_client.rs`, `transport/github_actions.rs`, `transport/oauth.rs`, `storage/sqlite.rs` | `google-colab-cli` headless driver, GitHub REST API, Google OAuth2 PKCE, SQLite storage. |

---

## 2. Core Workflows & Design Rules

### 2.1. Multi-Account Google Colab OAuth Login (Section 6)
- Ships with Google's public `colab-cli` desktop OAuth config bundled via `include_str!` (`discover_colab_cli_oauth_client()`), so **1-Click Login with Google** works out of the box without manual Client ID setup.
- Loopback redirect (`http://localhost:20129/custom/colab-cron/oauth/callback`) uses COOP-safe polling (`GET /oauth/status?state=...`).
- **Multi-worker `stdio-stream` pool rule**: Always persist transient auth/target state (`pending_oauth`, `completed_oauth`, `saved_runner_targets`) inside `ClusterSnapshot` and call `self.sync_from_storage()` before reads/mutations so sibling worker processes never hit `invalid or expired OAuth state` or stale target lists.

### 2.2. GitHub Actions Self-Hosted Runners on Colab (Section 7)
- Supports both **Organization** (`giauphan-kingking`) and **Personal Repo** (`owner/repo`) targets.
- **Endpoints**:
  - `POST /github-runners/launch` — single runner
  - `POST /github-runners/launch-batch` — 1–16 runners round-robined across enabled logged-in Colab accounts
  - `POST /github-runners/launch-multi` — bulk text parser supporting `owner/repo = TOKEN [xN]`, `owner/repo, TOKEN, N`, and raw `./config.sh --url https://github.com/owner/repo --token TOKEN`
  - `GET /github-runners/targets`, `POST /github-runners/targets/{upsert,bulk-upsert,delete,launch,launch-all,toggle-keepalive,heal}` — SQLite-persisted targets with **write-only** `registration_token` redaction (`SavedRunnerTargetSummary` exposes `has_registration_token: bool` only).
- **UI JS safety rule**: Batch results are rendered via `renderGhRunnerBatchList({ launched, summary_message })` in `src/ui/scripts_gh_runner.rs`. Always verify every `onclick` / helper reference is defined.

### 2.3. Headless Colab Session Boot & Reuse (`transport/colab_cli_exec.rs`)
- **Host prerequisite**: `google-colab-cli` (`colab`) must be installed on the Toolcase Gateway host:
  ```bash
  uv tool install google-colab-cli
  ```
  `find_colab_cli_bin()` resolves `COLAB_CLI_BIN`, `$HOME/.local/bin/colab`, `/usr/local/bin/colab`, and `PATH`.
- **Per-account isolation**: Writes each account's OAuth credentials to `/tmp/colab-cron-cli/<acct_slug>/.config/colab-cli/token.json` (`0600`) and session state to `/tmp/colab-cron-cli/<acct_slug>/sessions.json`.
- **CPU flag gotcha**: Omit `--gpu` when `gpu == GpuType::Cpu` (`google-colab-cli` silently falls back to `A100` on unrecognized `--gpu` values).
- **Session reuse (prevents HTTP 412)**: If `sessions.json` already lists `<sess_slug>`, run `colab exec` **first** (`reused:...`) before calling `colab new` (avoids Google's `HTTP 412 TooManyAssignmentsError`). If `exec` fails (pruned VM), fall back to `colab new` + `colab exec`.
- **Token hygiene**: Always delete temporary `boot_<sess>_<uuid>.py` immediately after `colab exec` (even on error).
- **Minimum runner version enforcement**: `build_runner_bash_script()` auto-fetches the latest `actions/runner` release tag from GitHub API (fallback `2.339.0`) and compares `.runner_version` so existing VMs auto-upgrade instead of failing with `Please upgrade your runner`.

### 2.4. 24/7 Runner Keep-Alive Watchdog (`service/gh_runner_keepalive.rs`)
- **Requires a GitHub PAT (`GITHUB_TOKEN`)** saved in Section 7 (`⚙ Runner Options → 💾 Save PAT`) with `repo` + `admin:org` (Classic PAT — no OAuth App or GitHub App needed). Short-lived `A...` registration tokens expire after 1 hour and cannot query `GET /actions/runners`.
- `ColabCronService::tick()` calls `reconcile_saved_runner_targets(false)` automatically:
  - Queries GitHub API for `online` runners matching `target.runner_name`.
  - If `online < target.count`, mints fresh registration tokens via PAT and boots **only** the missing slots (`{runner_name}-{slot}`), round-robining across enabled logged-in Colab accounts.
  - Persists `last_checked_at`, `last_online_count`, and `last_heal_message` in SQLite.

---

## 3. Live Debugging Runbook (Gateway Host, e.g. `sandbox-video`)

Check active Colab sessions & compute-unit balance for a logged-in account:
```bash
HOME=/tmp/colab-cron-cli/<acct> ~/.local/bin/colab \
  --auth=oauth2 --config /tmp/colab-cron-cli/<acct>/sessions.json sessions
HOME=/tmp/colab-cron-cli/<acct> ~/.local/bin/colab \
  --auth=oauth2 --config /tmp/colab-cron-cli/<acct>/sessions.json usage
```

Inspect `/tmp/gh-runner.log` inside a running Colab runner VM:
```bash
echo 'import os; print(open("/tmp/gh-runner.log").read()[-1000:] if os.path.exists("/tmp/gh-runner.log") else "NO LOG")' | \
  HOME=/tmp/colab-cron-cli/<acct> ~/.local/bin/colab \
  --auth=oauth2 --config /tmp/colab-cron-cli/<acct>/sessions.json exec -s <runner_name>
```

Common failure signatures:
- **`404 Not Found` on `runner-registration` + `Please upgrade your runner`**: Stale `actions/runner` version — fixed in `v1.13.1+` via `.runner_version` auto-upgrade.
- **`404 Not Found` without upgrade banner**: Expired 1-hour registration token or URL scope mismatch (Repo token used against Org URL or vice versa).
- **`412 Precondition Failed` (`TooManyAssignmentsError`)**: Account reached max concurrent Colab sessions (2 on Free, 3–5 on PayG/Pro). Reuse existing session or stop orphan sessions.
- **`google-colab-cli ('colab') not found`**: Install via `uv tool install google-colab-cli` on the Toolcase Gateway host.

---

## 4. Build, Test, Binary & Release Checklist

1. **Always work in a dedicated git worktree** (`git worktree add -b <branch> /tmp/wt-<name> main`) and **remove + prune** it after merging (`git worktree remove --force ... && git worktree prune -v`).
2. **Bump version** across `modules/colab-cron/Cargo.toml`, `Cargo.lock`, and `module.json` (`PATCH` for fixes, `MINOR` for features).
3. **Run full verification** (clear proxy env vars so `ureq` loopback mock tests pass inside sandboxes):
   ```bash
   cargo fmt --manifest-path modules/colab-cron/Cargo.toml --check
   cargo clippy --manifest-path modules/colab-cron/Cargo.toml --locked --all-targets --all-features -- -D warnings
   NO_PROXY=127.0.0.1,localhost HTTP_PROXY= HTTPS_PROXY= http_proxy= https_proxy= \
     cargo test --manifest-path modules/colab-cron/Cargo.toml --locked --all-features
   ```
   *(Watch for Rust 1.100 CI lints such as `clippy::map_unwrap_or` → use `.map_or_default(...)`.)*
4. **Rebuild tracked static binary** before committing:
   ```bash
   cargo build --manifest-path modules/colab-cron/Cargo.toml --release --target aarch64-unknown-linux-musl --locked
   cp modules/colab-cron/target/aarch64-unknown-linux-musl/release/colab-cron modules/colab-cron/colab-cron
   chmod +x modules/colab-cron/colab-cron
   ```
5. Push branch, open PR, pass all 8 GitHub CI + SonarCloud checks, merge (`--merge --delete-branch`), pull `main`, and verify `git worktree list` is clean.
