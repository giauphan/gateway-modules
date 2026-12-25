# Proxy Guard & Traffic Optimizer (`v1.74.3`)

> **Native Rust intercepting proxy, multi-tier upstream load balancer, local Mihomo/Clash Meta (Hysteria2) & Gost bridge manager, bandwidth optimizer, and isolated MCP server for Toolcase Gateway (`v0.18.1+`).**
> Blocks high-bandwidth bloat, mocks ad/telemetry scripts, split-routes public static CDNs direct, orchestrates local Mihomo/Gost rotating bridges without hardcoding, and load-balances paid upstream HTTP/HTTPS/SOCKS5 proxy pools—cutting proxy bandwidth costs by **60% to 95%** per automation flow.

## 1. Problem Statement: Why Does 1 Browser Flow Burn 16 MB to 30 MB?

Automated browser workflows (Playwright, Camoufox, Puppeteer, Selenium), scrapers, and mobile clients routed through paid residential or mobile proxies ($2 – $15 / GB) waste most of their traffic on non-essential assets:

| Traffic Component | Typical Size | Critical for Flow? | Action by Proxy Guard |
| :--- | :--- | :--- | :--- |
| **Browser & Extension Bloat** (`gvt1.com` Widevine, `openh264`, `adblockplus.org` / `easylist.to` / `ublockorigin.*` filter downloads) | **9 MB – 25 MB** | No | **Blocked (`204 No Content`)** |
| **Heavy Video & Media** (`.mp4`, `.webm`, hero streams, HTTP media guard) | **5 MB – 25 MB** | No | **Blocked (`204 No Content`)** |
| **Analytics & Tag Managers** (GTM, GA4, Meta Pixel) | **500 KB – 1.5 MB** | No | **Mocked (Harmless Stub JS)** |
| **Session Recording** (Hotjar, Microsoft Clarity, FullStory) | **1 MB – 3 MB** | No | **Blocked (`204` / Dropped WS)** |
| **Error Telemetry** (Sentry, Datadog RUM, New Relic) | **300 KB – 1 MB** | No | **Blocked (Empty JSON / `204`)** |
| **Custom Web Fonts** (`.woff2`, `.woff`, `.ttf`) | **800 KB – 2 MB** | No | **Blocked (`204 No Content`)** |
| **Public Static JS/CSS CDNs** (`static.xx.fbcdn.net`, `js.stripe.com`, `add_direct_bypass_domains`) | **1 MB – 8 MB** | **Yes** | **Split-Routed DIRECT (`BypassDirect` — 0 GB paid proxy, TLS & Dual-Tier LRU cache intact)** |
| **Core HTML & Essential JSON APIs** (auth, checkout, app endpoints) | **50 KB – 500 KB** | **Yes** | **Forwarded to Upstream Proxy Pool** |

A flow that previously consumed **16 MB – 30 MB** drops to **< 1 MB – 6 MB**, saving **60% to 95%** of paid proxy data while improving page-load latency.

### Zero-Hardcode Mihomo (Clash Meta / Hysteria2) & Gost Local Rotating Bridge (`v1.73.0+`)

- **1-Click Clash Subscription & `mihomo_backup.zip` Ingestion**: Downloads Clash YAML subscriptions (`User-Agent: Clash/1.18.0`, SSRF & redirect protected) or extracts uploaded `.zip` backups (`config.yaml` + `clash-rules/*` in pure Rust, skipping untrusted binaries and blocking Zip-Slip), automatically converting `"节点选择"` / `"PROXY"` from `select` to `load-balance` (`round-robin`), stripping duplicate `(server, port)` alias nodes, enforcing loopback-only `127.0.0.1:7890` + unprivileged DNS `127.0.0.1:1053`, and inferring 2-letter ISO countries (`US`, `JP`, `SG`, `KR`, `GB`, `DE`, `FR`, `HK`, ...).
- **Flexible Pool Registration Modes (`per_node`, `rotating_port`, `both`, `none`)**: Either injects dedicated per-node local `listeners:` (`127.0.0.1:27901..`) so country-pinned `country="US"` or `country="JP"` leases hit exact country Hysteria2 nodes, or registers the single rotating `127.0.0.1:7890` `mixed-port` (or `gost -C gost.yaml` on `127.0.0.1:1080`), with ELF CPU architecture validation (`aarch64` vs `x86_64`), `:3128` self-loop protection, and 3x sequential `checkip.windscribe.com` exit-IP rotation verification.

### RESI-Only Optimization, Strict Auth-Country Routing & Zero-Waste Paid-RESI Dialing (`v1.69.0+` / `v1.74.3`)

- **Strict Auth-Country Consistency & Fail-Closed Geo Enforcement (`v1.74.3`)**: Every selection path—normal candidate filtering (`selection.rs`), failover (`selection_fallback.rs`), `preferred_id` resolution, single-gateway rotatable fallback (`dispatch.rs`), active lease affinity reuse (`lease_affinity.rs`), and proxy testing (`proxy_test.rs`)—verifies **both** `auth.username` and `auth.password` (including password-routed Rayobyte `-country-XX` and dual-marker credentials) against the requested ISO country via `UpstreamProxy::has_auth_country_mismatch` / `ensure_auth_matches_country`. Conflicting adaptable residential proxies are rewritten cleanly; non-adaptable static or bridge proxies with conflicting inline credentials fail closed (`404` / `None`).
- **Provider-Scoped RESI Allowlist (`resi_allowed_providers`)**: When a requested country (e.g. `TW`) has no healthy static/bridge node and can only be served by a metered residential gateway, callers **must** supply an allowlisted `provider` (e.g. `{"country":"TW","provider":"sheerid"}` or `residential~TW~<session>~<provider>` on `:3128`); otherwise Proxy Guard fails closed (`404` on `/proxies/next`, `502` on `:3128`). Geo-strict clients must treat `404`/`502` as fatal rather than falling back to direct egress.
- **Zero-Speculative Paid-RESI Dialing (`v1.74.0+`)**: Paid per-GB residential gateways (`is_paid_metered_resi()`, e.g. Bifrost/Oxylabs) bypass Happy-Eyeballs parallel dual-leg racing (`hedged_dial`) and background 0-RTT idle socket pre-warming (`upstream_pool`)—preventing duplicate paid tunnel handshakes and Turnstile/WAF exit-IP splits while preserving sub-300ms hedged rescue and 0-RTT pre-warming on `static_ip` and flat-rate `bridge_resi` pools.
- **Metered-Pool Scoped Blocking (`resi_only_optimization: true`)**: Bandwidth-saving blocks (`Block204`, `MockScript`, Layer-2 streaming MIME Guard, and `TunnelBudgetPolicy`), `bytes_saved` / `resi_bytes_saved` / `resi_cost_saved_usd` counters, and routine request-log writes (`LEASE`, `Report OK`, `Forwarded (Upstream)`) apply **exclusively** when traffic routes through metered residential/mobile pools (`residential`, `resi`, `mobile`, `bifrost`, `oxylabs`).
- **Pre-`:3128` Client Savings Deduplication (`pre_interceptor_savings: true`, `v1.70.2+`)**: Browser clients running local Playwright `RouteOptimizer` bundle caches or `BypassDirect` CDN splices in front of `:3128` report pre-`:3128` `bytes_saved`, `blocked_requests`, and `direct_bypassed_requests` on both successful and failed RESI runs while stripping `:3128`-metered wire counters (`forwarded_requests`, `bytes_tx`, `bytes_rx`) so wire bytes are never double-counted.
- **Non-Destructive Window Checkpoints (`POST /custom/proxy-guard/metrics/checkpoint`, `v1.70.2+`)**: Snapshots a persistent baseline in SQLite `gateway.db` / `.state` without resetting cumulative telemetry, returning live `since_checkpoint` window deltas (`resi_upstream_bytes`, `resi_bytes_saved`, `resi_data_reduction_percentage`, `resi_cost_saved_usd`) in `GET /custom/proxy-guard/metrics`, MCP `get_metrics`, and the `#resi-efficiency` **Since Last Checkpoint** dashboard bar.
- **Unthrottled Unmetered Static/VPN Pools**: Traffic routed over flat-rate `static_ip`, `static_isp`, `vpn`, or `datacenter` pools bypasses heavy-content blocks and routine log churn so full media/CDN payloads load untouched without inflating residential USD savings, while still recording accurate per-pool `pool_stats` TX/RX bytes and surfacing genuine upstream errors (`407`, `502`, `404`).

## 2. Clean Architecture & Source Layout (`v1.74.3`)

`proxy-guard` is written in **Native Rust** (`< 800` LOC per file) organized along Clean Architecture boundaries:

```text
modules/proxy-guard/
├── Cargo.toml                  # Crate manifest (v1.74.3)
├── module.json                 # Declarative gateway manifest, SQLite schema & 19 MCP tools
├── run.sh                      # Precompiled binary launcher for stdio-stream & daemon modes
├── proxy-guard                 # Prebuilt release binary
├── config.example.json         # Split-routing & upstream pool configuration template
├── src/
│   ├── domain/                 # Pure entities, value objects, parsers & validation
│   ├── local_bridge/           # Zero-hardcode Mihomo (Clash Meta) & Gost local rotating bridges
│   │   ├── clash_yaml.rs       # Clash YAML optimizer (round-robin, IP dedup, country inference, listeners)
│   │   ├── gost_yaml.rs        # Gost YAML parser & loopback bind hardener
│   │   ├── sub_fetcher.rs      # SSRF-safe Clash subscription fetcher & pure-Rust .zip extractor
│   │   ├── process.rs          # ELF architecture validator & /proc-verified daemon lifecycle
│   │   ├── pool_sync.rs        # Upstream pool synchronization & 3x exit-IP rotation probe
│   │   └── runtime.rs          # High-level apply/stop/status bridge controller
│   ├── ports.rs                # Inbound & outbound trait contracts
│   ├── service/                # Application orchestrator, circuit breaker, quota & report dedup
│   ├── rules_engine/           # Deterministic matcher (exact > suffix > catalog > default_route)
│   ├── http_cache/             # Opt-in Dual-Tier bounded LRU HTTP/HTTPS cache (RFC 9110)
│   ├── request_optimizer/      # Tracking query stripper, hop-by-hop sanitizer & compression headers
│   ├── proxy_pool/             # Multi-tier upstream pool, strict auth-country selection/fallback & 8 strategies
│   ├── proxy_server/           # Dual-protocol `:3128` HTTP/CONNECT + SOCKS5/UDP listener
│   ├── script_generator/       # Playwright (TS/Py), Camoufox tiered pool, Puppeteer, mitmproxy
│   ├── storage/                # Gateway SQLite (`mod_proxy_guard__*`) + file fallback + ZIP debug logs
│   ├── ui/                     # Zero-CDN embedded dark-theme dashboard & inline SVG charts
│   ├── handlers/               # HTTP REST routes, OpenAI `/v1/chat/completions`, MCP schema adapter
│   └── mcp/                    # JSON-RPC 2.0 Streamable HTTP & MCP tool execution adapter
└── tests/                      # Automated unit & E2E integration test suites (zero warnings)
```

Detailed companion guides in the repository root:
- `docs/PROXY_GUARD_INTEGRATION.md` — End-to-end gateway and service integration patterns
- `docs/PROXY_GUARD_API_PAYLOAD_REFERENCE.md` — Full JSON request/response payload schemas
- `docs/PLAYWRIGHT_INTEGRATION.md` — Playwright & Camoufox browser recipes

## 3. Complete 19-Tool MCP Catalog & HTTP Endpoints

On `/mcp/proxy-guard` and `/custom/proxy-guard/mcp`, call tools by their **unprefixed** name below (on global `/mcp`, prefix with `proxy-guard__`):

| Tool Name | Required Args | Key Optional Parameters | Description |
| :--- | :--- | :--- | :--- |
| `manage_local_bridge` | `action` | `subscription_url`, `zip_base64`, `config_yaml`, `external_only`, `work_dir`, `bin_path`, `mixed_port`, `per_node_base_port`, `port`, `register_mode`, `pool_name`, `protocol`, `deduplicate_by_ip`, `round_robin_group`, `start_daemon`, `verify_rotation`, `samples`, `target_url`, `remove_from_pool` | Configures, starts/stops, syncs into the upstream pool, and tests 3x IP rotation for local Mihomo (`127.0.0.1:7890`) and Gost (`127.0.0.1:1080`) bridges. |
| `provider_analytics` | *(none)* | `provider`, `country`, `limit` | Per-provider proxy classification (`clean_static`, `probation_static`, `quarantined_static`, `residential_fallback`) & static-vs-RESI offload metrics. |
| `get_next_proxy` | *(none)* | `country`, `region`, `pool`, `tag`, `session_id`, `provider`, `strategy`, `dynamic_clean`, `round_robin`, `preferred_id`, `exclude_ids`, `protocol`, `mode`, `mask_credentials` | Leases the next healthy upstream proxy (or `:3128` module proxy config). |
| `list_upstream_proxies` | *(none)* | *(none)* | Lists all registered upstream proxies with masked credentials, pool/region/country tags, and health scores. |
| `add_upstream_proxy` | *(none)* | `url`, `proxies`, `protocol`, `server_address`, `port`, `tls_sni`, `account`, `password`, `name`, `country`, `region`, `region_only`, `auto_region`, `pool_name`, `sticky_session`, `tags` | Registers single or bulk proxies via URI, pasted `curl -x` command, or structured JSON. |
| `update_upstream_proxy` | `id` | `name`, `url`, `protocol`, `server_address`, `port`, `tls_sni`, `account`, `password`, `country`, `region`, `region_only`, `pool_name`, `tags`, `sticky_session`, `enabled`, `reset_health` | Updates an existing proxy record in place. |
| `batch_update_proxies` | *(none)* | `ids`, `updates`, `protocol`, `port`, `tls_sni`, `account`, `password`, `country`, `region`, `region_only`, `pool_name`, `tags`, `weight`, `enabled`, `reset_health` | Atomically updates shared fields across `ids` or per-record patches via `updates` array. |
| `remove_upstream_proxy` | *(none)* | `id`, `ids` | Removes a single proxy by `id` or bulk-deletes multiple proxies via `ids`. |
| `range_check_proxies` | *(none)* | `url`, `protocol`, `server_address`, `port`, `account`, `password`, `country`, `region`, `region_only`, `pool_name`, `tags`, `add_healthy`, `round_robin`, `timeout_secs` | Expands host/IP ranges, probes exit IPs concurrently, and optionally imports healthy endpoints. |
| `test_proxy` | *(none)* | `id`, `url`, `tls_sni`, `auto_learn_tls_sni`, `country`, `region`, `target_url`, `timeout_secs`, `record_health` | Executes a live SSRF-protected connectivity probe through a specific proxy ID, ad-hoc URL, or next pool candidate. |
| `set_rotation_strategy` | `strategy` | *(none)* | Sets active pool strategy (`cost_bandit`, `p2c_peak_ewma`, `dynamic_clean`, `clean_strict`, `round_robin`, `sticky_session`, `lowest_failures`, `random`). |
| `evaluate_url` | `url` | `method`, `resource_type` | Evaluates how the rules engine handles a URL (`Block`, `Mock`, `BypassDirect`, or `ForwardUpstream`). |
| `optimize_flow` | `requests` | *(none)* | Analyzes a batch of HTTP URLs or HAR 1.2 entries and computes bandwidth & USD savings. |
| `configure_rules` | *(none)* | `block_analytics`, `block_ads`, `block_telemetry`, `block_media`, `block_fonts`, `cost_per_gb_usd`, `add_whitelist_domains`, `add_blocked_domains`, `add_direct_bypass_domains`, `add_pool_routes`, `default_route`, `cache`, `resi_allowed_providers`, `client_preferred_countries`, `provider_preferred_countries` | Updates blocking categories, split-routing domains, preferred countries, cache settings, and RESI allowlists. |
| `generate_script` | `target` | *(none)* | Generates zero-bloat interceptor code for `playwright_ts`, `playwright_py`, `camoufox_tiered_py`, `puppeteer_ts`, or `mitmproxy_py`. |
| `get_metrics` | *(none)* | `checkpoint`, `clear_checkpoint`, `label` | Returns cumulative & RESI-scoped metrics and `since_checkpoint` window delta. |
| `get_request_logs` | *(none)* | `limit` | Returns recent intercepted request audit entries. |
| `chat` | *(none)* | `messages`, `prompt` | OpenAI-compatible natural-language assistant for querying pool health or URL disposition. |
| `list_models` | *(none)* | *(none)* | Lists OpenAI-compatible model identifiers exposed by `proxy-guard`. |

### Local Bridge HTTP Endpoints (`/custom/proxy-guard/bridges/*`)

- `GET /bridges/status` — Daemon liveness (`running`, `pid`, `port_listening`), binary ELF architecture readiness, masked subscription URL, node count, registered pool count, and log tails for Mihomo & Gost.
- `POST /bridges/mihomo/apply` — Optimize `subscription_url` / `zip_base64` / `config_yaml`, start/restart `mihomo`, sync proxies (`per_node`, `rotating_port`, `both`, `none`), and optionally run 3x rotation check.
- `POST /bridges/mihomo/stop` — Stop managed `mihomo` daemon and optionally remove `bridge:mihomo` proxies (`remove_from_pool`).
- `POST /bridges/gost/apply` — Harden `gost.yaml` to loopback `127.0.0.1:<port>`, start/restart `gost -C gost.yaml`, and register in pool.
- `POST /bridges/gost/stop` — Stop managed `gost` daemon and optionally remove `bridge:gost` proxies.
- `POST /bridges/test-rotation` — Execute sequential multi-sample (`samples: 3`) exit-IP probes against `https://checkip.windscribe.com/` to verify IP rotation.

## 4. Build, Verification & Quality Gates

```bash
cd modules/proxy-guard
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-targets --all-features
```
