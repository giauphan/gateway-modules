# Proxy Guard & Traffic Optimizer

> **Native Rust proxy traffic optimizer & bandwidth saver for Toolcase Gateway.**  
> Intercepts high-bandwidth assets, ad networks, telemetry beacons, and tracking scripts before they reach paid upstream proxies, reducing proxy data consumption by **60% to 95%** per automation flow.

---

## 1. Problem Statement: Why Does 1 Flow Consume >16 MB to 30 MB?

When running automated browser workflows (Playwright, Puppeteer, Selenium), scrapers, or mobile clients through paid residential/mobile proxies (often costing $2 – $15 / GB), bandwidth costs add up exponentially:

| Traffic Component | Typical Size | Critical for Flow? | Action by Proxy Guard |
| :--- | :--- | :--- | :--- |
| **Browser Background Bloat** (`edgedl.me.gvt1.com` Widevine, `openh264`, update) | **9 MB – 20 MB** | ❌ No | **Blocked (204 No Content)** |
| **Heavy Video & Media** (`.mp4`, `.webm`, hero assets) | **5 MB – 25 MB** | ❌ No | **Blocked (204 No Content)** |
| **Analytics & Tag Managers** (GTM, GA4, Meta Pixel) | **500 KB – 1.5 MB** | ❌ No | **Mocked (Harmless Stub JS)** |
| **Session Recording** (Hotjar, Microsoft Clarity, FullStory) | **1 MB – 3 MB** | ❌ No | **Blocked (204 / Dropped WS)** |
| **Error Telemetry** (Sentry, Datadog RUM, New Relic) | **300 KB – 1 MB** | ❌ No | **Blocked (Empty JSON / 204)** |
| **Custom Web Fonts** (`.woff2`, `.woff`, `.ttf`) | **800 KB – 2 MB** | ❌ No | **Blocked (204 No Content)** |
| **Public Static JS/CSS CDNs** (`static.xx.fbcdn.net`, `js.stripe.com`, custom `add_direct_bypass_domains`) | **1 MB – 8 MB** | ✅ **YES** | **Split-Routed DIRECT (`BypassDirect` — 0 GB paid proxy, TLS & cache intact)** |
| **Core Document HTML & Essential JSON APIs** (`services.domain.example`, `app.example`, `auth.meta.com`) | **50 KB – 500 KB** | ✅ **YES** | **Forwarded to Upstream Proxy** |

**Result**: A flow that previously burned **16 MB – 30 MB** is compressed down to **< 1 MB – 6 MB**, saving **60% to 95% of proxy bandwidth and cost**!

---

## 2. Architecture & Clean Architecture Layers (v1.52.0)

`proxy-guard` is authored in **100% Native Rust** following Clean Architecture and Domain-Driven Design (DDD) principles:

```text
modules/proxy-guard/
├── Cargo.toml          # Single source of truth (v1.52.0)
├── module.json         # Declarative gateway manifest & MCP schemas
├── run.sh              # Sub-millisecond precompiled binary launcher
├── proxy-guard         # Native prebuilt release binary
├── config.example.json # Gateway configuration template (Domain Example + App Example split-routing preset)
├── src/
│   ├── domain/         # Pure business rules, entities, metrics, and value objects
│   │   ├── metrics.rs  # Domain metrics aggregation, per-pool stats & telemetry
│   │   ├── rules.rs    # Domain split-routing rules (Reject / Direct / Pool)
│   │   ├── proxy.rs    # Upstream proxy entities, pool tagging, 407 quarantine TTL, and sticky session templates
│   │   ├── proxy_parser.rs # Canonical proxy URI/host:port parser & validation
│   │   ├── proxy_range.rs  # Host/IP range expansion (e.g. v150-159, 192.0.2.150-159)
│   │   ├── proxy_types.rs  # Newtype proxy identifiers & typed strategies
│   │   ├── proxy_update.rs # Domain patch entity & validation for editing proxy records
│   │   └── mod.rs      # Domain re-exports
│   ├── ports.rs        # Inbound and Outbound port traits
│   ├── service/        # Application orchestrator service & management submodules
│   ├── rules_engine/   # Domain rules matcher & catalog (exact > suffix > catalog > default_route)
│   │   ├── catalog/    # Static catalogs: analytics, advertising, media_fonts, browser_noise
│   │   └── mod.rs      # Engine dispatcher & deterministic precedence
│   ├── http_cache/     # Opt-in bounded LRU HTTP response cache & RFC 9110 header helpers
│   ├── request_optimizer/ # Hop-by-hop & tracking query rewriter
│   │   ├── constants.rs# Static query and header stripped lists
│   │   └── mod.rs      # Header rewriting & RFC 9110 compression negotiator
│   ├── proxy_pool/     # Named multi-proxy pool manager (TTL sticky sessions, Group Proxy materialization, 407 quarantine & failover)
│   │   └── group.rs    # Group/Range Proxy per-group round-robin & sticky host materializer
│   ├── proxy_server/   # Multithreaded HTTP/CONNECT interceptor with zero-MITM tunneling & SSRF protection
│   │   ├── http.rs     # Plain HTTP request interception, safe cache & byte metering
│   │   ├── http_stream.rs # HTTP response streaming, hop-by-hop framing & upstream pool retry
│   │   ├── tunnel.rs   # Early CONNECT blocking, transparent TCP splicing & per-pool TX/RX metering
│   │   ├── utils.rs    # SSRF verification, 60s TTL DNS cache, Proxy-Authorization & SOCKS5 handshake
│   │   └── mod.rs      # Server loop & atomic RAII connection guard
│   ├── mock_factory.rs # Synthetic mock generation (prevents client JS crashes)
│   ├── script_generator/ # Persistent-context Playwright (TS/Py + optional cache/browser_assets), Puppeteer, mitmproxy
│   ├── storage/        # Gateway SQLite (`gateway.db` `mod_proxy_guard__*` tables) + File fallback & legacy `.state` migration
│   ├── ui/             # Embedded interactive dashboard (0 external CDN bytes)
│   │   ├── mod.rs      # Sticky top action bar, KPI cards, proxy pool, split-routing & logs UI
│   │   ├── module_proxy.rs # Module proxy 4-field card, password controls & 1-click tool setup tabs
│   │   ├── charts.rs   # Inline SVG charts (disposition donut, bandwidth bars, per-pool & 407 health)
│   │   ├── tables.rs   # Dashboard table renderers (proxies + Use Module pin, rules, logs, pools)
│   │   ├── styles.rs   # Embedded dark-theme CSS
│   │   ├── scripts.rs  # Client-side action menu, tool-tab copy, rule editor, auto-refresh & toasts
│   │   └── scripts_bulk.rs # Multi-select delete, edit modal, range-check & bulk import scripts
│   ├── handlers/       # Interface adapters (HTTP routes, MCP schema generation & dispatcher)
│   ├── rpc.rs          # stdio-stream framing helpers
│   └── mcp/            # Model Context Protocol tools adapter
└── tests/              # Automated integration & unit test suite (150 tests)
```

> [!NOTE]
> Detailed integration guide: [docs/PROXY_GUARD_INTEGRATION.md](../../docs/PROXY_GUARD_INTEGRATION.md)  
> Complete API & payload specifications: [docs/PROXY_GUARD_API_PAYLOAD_REFERENCE.md](../../docs/PROXY_GUARD_API_PAYLOAD_REFERENCE.md)

---

## 3. Deployment Modes

### Mode A: Standalone / Gateway Module HTTP, HTTPS & SOCKS5 Proxy (`:3128`)
Inside Toolcase Gateway, the local intercepting proxy listener auto-starts on port `3128` (configurable via `proxy_listener_port`, CLI `--proxy-port`, or `PROXY_GUARD_PROXY_PORT`; set `0` to disable) and transparently auto-detects both **HTTP/HTTPS CONNECT** and **inbound SOCKS5 (RFC 1928 `CONNECT` + `UDP ASSOCIATE`, RFC 1929 auth)** on the same port:
```bash
./proxy-guard --proxy-port 3128 --upstream "http://user:pass@proxy.example.com:7777"
```

Configure HTTP, HTTPS, or SOCKS5 tools (`curl`, `httpx`, `requests`, Playwright, Puppeteer, Camoufox, or 4-field `Server address` / `Port` / `Account` / `Password` apps) to route via `http://127.0.0.1:3128` or `socks5://127.0.0.1:3128` (or a direct DNS-only hostname / origin IP with TCP `3128` open, since Cloudflare-proxied hostnames drop non-HTTP raw proxy ports):
```bash
# Unauthenticated (when public proxy password is not set; auto-rotates pool)
curl -x http://auto:x@127.0.0.1:3128 https://example.com

# Inbound SOCKS5 with country + sticky session routing
curl -x "socks5h://~US~worker1:<PROXY_PASSWORD>@127.0.0.1:3128" https://api.ipify.org

# Bare 2-letter ISO country routing (selects US / JP / VN proxies; password required if configured)
curl -x "http://us:<PROXY_PASSWORD>@127.0.0.1:3128" https://api.ipify.org

# Dynamic Clean load balancing (prefers high-success-rate static_ip -> overflows to Resi RR)
curl -x "http://~US~worker1~domain~clean:<PROXY_PASSWORD>@127.0.0.1:3128" https://services.domain.example
curl -x "http://clean-US-muse:<PROXY_PASSWORD>@127.0.0.1:3128" https://api.app.example
curl -x "http://auto:<PROXY_PASSWORD>@127.0.0.1:3128" -H "X-Proxy-Dynamic-Clean: true" https://api.ipify.org

# Force Round-Robin proxy rotation instead of keeping a sticky/leased proxy (CLI, header, or account)
./proxy-guard --proxy-port 3128 --round-robin
curl -x "http://rr:<PROXY_PASSWORD>@127.0.0.1:3128" https://api.ipify.org
curl -x "http://rr-US:<PROXY_PASSWORD>@127.0.0.1:3128" https://api.ipify.org
curl -x "http://~US~worker1~rr:<PROXY_PASSWORD>@127.0.0.1:3128" https://api.ipify.org
curl -x "http://auto:<PROXY_PASSWORD>@127.0.0.1:3128" -H "X-Proxy-Round-Robin: true" https://api.ipify.org

# Pool / country / sticky session / provider routing via Proxy-Authorization (<pool>~<CC>~<session>[~<provider>] or id-<proxy_id>)
curl -x "http://surfshark~US~worker1:<PROXY_PASSWORD>@127.0.0.1:3128" https://api.ipify.org
```
**Load Balancer & Access Control Hardening on `:3128`**:
- **Public Proxy Password**: Set via Dashboard (`🔒 Set Password`), `POST /config` (`{"proxy_password": "..."}`), or `PROXY_GUARD_PROXY_PASSWORD` so unauthenticated/wrong-password requests fail closed with `407 Proxy Authentication Required`.
- **Client IP Allowlist (`client_ip_allowlist` / `PROXY_GUARD_CLIENT_IP_ALLOWLIST`)**: Fail-closed exact IPv4/IPv6 & CIDR (`/0..=32`, `/0..=128`, including IPv4-mapped IPv6) enforcement right at TCP `accept()` to keep unauthorized actors out. Empty list allows all clients.
- **RESI Fixed-Provider Allowlist (`resi_allowed_providers` / `PROXY_GUARD_RESI_ALLOWED_PROVIDERS` / `--resi-allowed-providers`)**: Fail-closed fixed provider policy for residential (`RESI`) proxies. When non-empty (e.g. `["meta", "domain"]`), RESI proxies are only eligible when the client specifies (via `~<provider>`, `provider-<provider>`, `cc-<CC>-<provider>`, `X-Proxy-Provider`, or REST/MCP `provider`) or targets an allowed provider; all other or missing providers skip RESI (falling back to `StaticIp` or failing closed). Empty list allows all providers.
- **Max Concurrent Connections per Upstream Proxy (`max_concurrent_per_proxy` / `PROXY_GUARD_MAX_CONCURRENT_PER_PROXY`)**: Enforces a per-proxy concurrency cap (`0` = unlimited) with RAII slot guards, automatically skipping saturated proxies during selection and failover so no single IP gets hammered.
- **Auto-Cooldown on HTTP `429` / `403`**: Rate-limited or anti-bot rejected upstream proxies automatically enter a **60-second cooldown** with transparent failover to the next healthy proxy (also triggerable via `POST /proxies/report` with `status_code: 429 | 403` or `rate_limited: true`).

Pass `protocol` (`http` / `socks5`), `country`, `pool`, `session_id`, `provider`, `round_robin=true`, `dynamic_clean=true`, or `preferred_id` to `GET /module-proxy` for ready-to-use 4-field JSON (`server_address`, `port`, `account`, `password`) plus `socks5_proxy`, `local_url`, and `ssh_tunnel`.

### Mode B: Upstream Multi-Proxy Pool & `Dynamic Clean` Load Balancer
Proxy Guard manages a pool of paid upstream proxies with automatic rotation and cleanliness-first load balancing:
- **Dynamic Clean (`dynamic_clean` — Static IP → Resi RR + High Success Rate)**:
  1. **Tier 1 (`StaticIp`: Surfshark, `static_ip`, `static_isp`, `vpn`, `isp`)**: Prioritizes clean, non-saturated, non-cooldown static proxies ranked by **highest success rate (`success_rate_bps`)**, **lowest failure count**, and **lowest active connections** (tie-broken via round-robin).
  2. **Tier 2 (`Residential`: Bifrost, Oxylabs Resi, DataImpulse, Evomi, IPRoyal, `residential`/`resi`)**: When Tier 1 has no eligible clean/available proxy (none for that country, saturated at `max_concurrent_per_proxy`, in 429/403 cooldown, or unhealthy), automatically overflows to residential proxies within the top **5% (500 bps) success-rate band** using a dedicated **strict Round-Robin** cursor so no single residential IP is hammered while degraded proxies are skipped.
  3. **Tier 3 (`Other`)**: Graceful fallback to remaining high-success-rate proxies via round-robin.
  - Activate globally via `POST /proxies/strategy` (`{"strategy": "dynamic_clean"}`), per-request via `"dynamic_clean": true` on `POST /proxies/next` & MCP `get_next_proxy`, via `X-Proxy-Dynamic-Clean: true`, or via `:3128` username routing (`clean`, `clean-US`, `~US~s1~clean`).
- **Round-Robin**: Distributes load equally across proxies.
- **Sticky 10m (Auto-Rotate)** (`sticky_session` / `sticky_10m` / `timed_10m`): Pins traffic (per `session_id` or per pool/country slot when `session_id` is omitted) to 1 proxy IP for a **10-minute (600s) window**, then automatically switches to a different proxy IP when the 10-minute TTL expires (or immediately on failure/407).
- **Lowest Failures**: Dynamically routes through the healthiest proxy in the pool.
- **Random**: Randomly selects a proxy from the pool.
- **Dynamic Country & Sticky Residential Templates**: Supports Oxylabs (`-cc-us`, `-sessid-<hex>-sesstime-10`), Bifrost (`-country-us-session-<id>-ttl-300`, preserving lowercase `-country-xx` and replacing `-session-<id>` in place), and custom `sticky_session.username_template` (`{base_user}`, `{country}`, `{COUNTRY}`, `{session_id}`, `{ttl_secs}`, `{ttl_mins}`) configurable right in the Dashboard UI.
- **Automatic Tier Tagging (`static_ip` / `residential` / `datacenter`)**: Residential (`pr.*`, `customer-*`, `*resi*`, Bifrost) and Datacenter (`dc.*`, `user-dc*`) proxies are auto-tagged; filter with `"tag": "residential"` or `"pool": "static_ip"` as needed.
- **Health Reporting (`POST /proxies/report`)**: Clients can report `{"id": "...", "success": false, "status_code": 429}` (60s cooldown), `status_code: 407` (300s quarantine), or `success: true` (immediate recovery).
- **Per-Request Strategy Setting**: Override strategy per request via `X-Proxy-Strategy` header, `X-Proxy-Round-Robin: true` (or `rr` / `~rr` account), `X-Proxy-Dynamic-Clean: true`, or `GET /proxies/next?round_robin=true` / `?strategy=dynamic_clean`.

Manage proxies via API, Gateway Settings UI (`/modules/proxy-guard/config`), or Interactive Dashboard (`/custom/proxy-guard/ui`):
```bash
curl -X POST http://127.0.0.1:3128/custom/proxy-guard/proxies/add \
  -H "Content-Type: application/json" \
  -d '{"url": "http://user:pass@proxy.example.com:7777#US", "name": "oxylabs-1"}'
```

**Multi-Proxy Pool & `-cc-<country>` Acronym (`upstream_proxy_pool` + `default_country`)**:
Enter clean `http://username:password@host:port` lines in `upstream_proxy_pool` (deduplicated automatically by unique proxy ID) and set the **Country Acronym** field (`default_country`):
- Enter `VN` / `US` to tag the country acronym, **or** enter `-cc-vn` (or enable `append_cc_to_username: true`) to automatically inject `-cc-vn` into each proxy's username (`http://username-cc-vn:password@host:port`).
When querying `GET /proxies/next?country=VN`, `proxy-guard` first matches proxies tagged with `VN`, and falls back to dynamic residential country adaptation (`-cc-vn`, `_cc_vn`, `-country-vn`, `-zone-vn`) if supported by the proxy username.

### Mode C: Toolcase Gateway & MCP for AI Agents
Integrated out of the box with Toolcase Gateway via `stdio-stream`:
- Model Context Protocol tools:
  - `proxy-guard__evaluate_url`: Inspect any URL and check whether it will be blocked, mocked, or forwarded.
  - `proxy-guard__optimize_flow`: Analyze an entire batch of requests / HAR 1.2 log entries and calculate exact bandwidth & dollar savings.
  - `proxy-guard__add_upstream_proxy`: Dynamically add upstream proxies to the pool.
  - `proxy-guard__list_upstream_proxies`: List registered proxies with credentials securely masked.
  - `proxy-guard__get_next_proxy`: Selects the next upstream proxy from the pool according to rotation strategy (round-robin, sticky, lowest-failures, country) and returns ready-to-use Playwright/Puppeteer configurations.
  - `proxy-guard__remove_upstream_proxy`: Remove one upstream proxy by `id` or multiple records in batch via `ids`.
  - `proxy-guard__update_upstream_proxy`: Edit an existing upstream proxy record (`name`, `pool_name`, `protocol`, `server_address`, `port`, `account`, `password`, `country`, `tags`, `enabled`, `reset_health`).
  - `proxy-guard__set_rotation_strategy`: Set rotation strategy (`round_robin`, `sticky_session`, `lowest_failures`, `random`).
  - `proxy-guard__generate_script`: Output ready-to-run automation interceptors.
  - `proxy-guard__get_metrics`: View real-time bandwidth and dollar savings.
  - `proxy-guard__get_request_logs`: Query live intercepted request audit logs and request reduction percentages.
  - `proxy-guard__configure_rules`: Toggle categories or add custom whitelist, blacklist, or `add_direct_bypass_domains` split-routing entries.

### Interactive Dashboard UI (`/custom/proxy-guard/ui`)
`proxy-guard` serves a self-contained, zero-CDN HTML dashboard at `/custom/proxy-guard` and `/custom/proxy-guard/ui` (and `/ui` or `/`):
- **`🔌 Module Proxy Connection & Tool Setup` Card**: Protocol selector (`http` / `socks5`), **✨ Dynamic Clean** toggle (`~<CC>~<session>~clean`), copyable 4-field credentials (`Server address`, `Port`, `Account`, `Password`), public password controls (`🔒 Set Password` / `Clear`), **🛡️ Client IP Allowlist** & **⚖️ Max / Proxy** load balancer controls, Target switcher (`🎯 Direct Origin`, `🏠 127.0.0.1`, `🔐 Copy SSH Tunnel`), `🧪 Test Module Proxy` HTTP/HTTPS live probe, and 1-click setup tabs (`4-Field Apps`, `Playwright TS`, `Playwright Py`, `Puppeteer`, `Camoufox`, `requests / httpx`, `cURL & Env`).
- **Group Proxies by Country (Enabled by Default)**: Collapsible country group headers (`🌍 US`, `🌍 JP`, `🌍 Unspecified`) with healthy counts, per-country **Select All** checkboxes, **🧪 Test Group** concurrent health probe, quick **"Use `<CC>` in Module Proxy"** action, country filter dropdown, and `sessionStorage` state persistence.
- **4-Field Upstream Registration, Quick-Select Pools/Tags, Sticky Templates & Group Proxy Range**: Quick-Add & Edit modals include Pool/Tag `<select>` presets (`residential`, `datacenter`, `mobile`, `static_isp`, `static_ip`, `Custom...`), **Sticky / Dynamic Template** + **TTL (s)** controls (Bifrost, Oxylabs, DataImpulse), and host/IP range support stored as compact Group Proxy records (`Group · N IPs` badge) with multi-select bulk delete (`🗑️ Delete Selected (N)`).
- **Sticky Navigation & `⚡ Actions ▾` Menu**: Switch rotation strategy (`round_robin`, `lowest_failures`, `sticky_session`, `random`, `dynamic_clean`), switch default split route (`forward_upstream` / `direct`), toggle 10s auto-refresh, export `/metrics` JSON, reset cumulative metrics, or clear request logs.
- **4 Inline SVG Charts & Cooldown/Quarantine Controls**: Request Disposition Donut, Bandwidth Saved vs. Upstream TX/RX, Per-Pool Traffic Breakdown, and Proxy Pool Health with live **Cooldown (XXs)** (HTTP 429/403) and **407 Quarantine** badges, one-click **Restore**, and live **Client IP** audit logs.

### Playwright & Headless Browser Integration
For full integration recipes (TypeScript, Python, CI `playwright.config.ts`, route interception, and proxy rotation), refer to the dedicated guide:
👉 [**Playwright Integration Guide**](../../docs/PLAYWRIGHT_INTEGRATION.md)

---

## 4. Verification & Tests

Run the full integration test suite:
```bash
cargo test
cargo clippy --all-targets --all-features -- -D warnings
cargo fmt --check
```

All 150 automated tests pass with zero warnings, zero `unsafe`, and zero host dependencies.
