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
| **Core Document HTML & Essential JSON APIs** (`services.sheerid.com`, `muse.ai`, `auth.meta.com`) | **50 KB – 500 KB** | ✅ **YES** | **Forwarded to Upstream Proxy** |

**Result**: A flow that previously burned **16 MB – 30 MB** is compressed down to **< 1 MB – 6 MB**, saving **60% to 95% of proxy bandwidth and cost**!

---

## 2. Architecture & Clean Architecture Layers (v1.31.0)

`proxy-guard` is authored in **100% Native Rust** following Clean Architecture and Domain-Driven Design (DDD) principles:

```text
modules/proxy-guard/
├── Cargo.toml          # Single source of truth (v1.31.0)
├── module.json         # Declarative gateway manifest & MCP schemas
├── run.sh              # Sub-millisecond precompiled binary launcher
├── proxy-guard         # Native prebuilt release binary
├── config.example.json # Gateway configuration template (SheerID + Muse.ai split-routing preset)
├── src/
│   ├── domain/         # Pure business rules, entities, metrics, and value objects
│   │   ├── metrics.rs  # Domain metrics aggregation, per-pool stats & telemetry
│   │   ├── rules.rs    # Domain split-routing rules (Reject / Direct / Pool)
│   │   ├── proxy.rs    # Upstream proxy entities, pool tagging, 407 quarantine TTL, and sticky session templates
│   │   ├── proxy_parser.rs # Canonical proxy URI/host:port parser & validation
│   │   ├── proxy_types.rs  # Newtype proxy identifiers & typed strategies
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
│   ├── proxy_pool/     # Named multi-proxy pool manager (TTL sticky sessions, 407 quarantine & failover)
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
│   │   ├── charts.rs   # Inline SVG charts (disposition donut, bandwidth bars, per-pool & 407 health)
│   │   ├── tables.rs   # Dashboard table renderers (proxies, rules, logs, pools)
│   │   ├── styles.rs   # Embedded dark-theme CSS
│   │   └── scripts.rs  # Client-side action menu, rule editor, auto-refresh & toast notifications
│   ├── handlers/       # Interface adapters (HTTP routes, MCP schema generation & dispatcher)
│   ├── rpc.rs          # stdio-stream framing helpers
│   └── mcp/            # Model Context Protocol tools adapter
└── tests/              # Automated integration & unit test suite (129 tests)
```

> [!NOTE]
> Detailed integration guide: [docs/PROXY_GUARD_INTEGRATION.md](../../docs/PROXY_GUARD_INTEGRATION.md)  
> Complete API & payload specifications: [docs/PROXY_GUARD_API_PAYLOAD_REFERENCE.md](../../docs/PROXY_GUARD_API_PAYLOAD_REFERENCE.md)

---

## 3. Deployment Modes

### Mode A: Standalone / Gateway Module HTTP & HTTPS Proxy (`:3128`)
Inside Toolcase Gateway, the local intercepting proxy listener auto-starts on port `3128` (configurable via `proxy_listener_port`, CLI `--proxy-port`, or `PROXY_GUARD_PROXY_PORT`; set `0` to disable), or run standalone chained to your upstream paid proxy:
```bash
./proxy-guard --proxy-port 3128 --upstream "http://user:pass@pr.oxylabs.io:7777"
```

Configure HTTP or HTTPS tools (`curl`, `httpx`, `requests`, Playwright, Puppeteer, Camoufox) to route via `http://127.0.0.1:3128` — avoiding client tool errors against `https://` or authenticated upstream proxies:
```bash
# Unauthenticated (auto-rotates pool)
curl -x http://127.0.0.1:3128 https://example.com

# Pool / country / sticky session routing via Proxy-Authorization (<pool>~<CC>~<session> or id-<proxy_id>)
curl -x "http://surfshark~US~worker1:x@127.0.0.1:3128" https://api.ipify.org
```

### Mode B: Upstream Multi-Proxy Pool with Dynamic Rotation
Proxy Guard manages a pool of paid upstream proxies with automatic rotation:
- **Round-Robin**: Distributes load equally across proxies.
- **Sticky 10m (Auto-Rotate)** (`sticky_session` / `sticky_10m` / `timed_10m`): Pins traffic (per `session_id` or per pool/country slot when `session_id` is omitted) to 1 proxy IP for a **10-minute (600s) window**, then automatically switches to a different proxy IP when the 10-minute TTL expires (or immediately on failure/407).
- **Lowest Failures**: Dynamically routes through the healthiest proxy in the pool.
- **Random**: Randomly selects a proxy from the pool.
- **Sticky Residential Sessions (`-sessid-<hex>-sesstime-10`)**: Passing `session_id` to `POST /proxies/next` automatically injects a provider-safe alphanumeric sticky session token into residential proxy usernames so all requests in a session keep one clean exit IP.
- **Automatic Tier Tagging (`residential` / `datacenter`)**: Residential (`pr.*`, `customer-*`, `*resi*`) and Datacenter (`dc.*`, `user-dc*`) proxies are auto-tagged; filter with `"tag": "residential"` to avoid mixing datacenter IPs.
- **Health Reporting (`POST /proxies/report`)**: Clients can report `{"id": "...", "success": false}` to increment `failure_count` and guide `lowest_failures` failover.
- **Per-Request Strategy Setting**: Override strategy per request via `X-Proxy-Strategy` header or `GET /proxies/next?strategy=lowest_failures`.

Manage proxies via API, Gateway Settings UI (`/modules/proxy-guard/config`), or Interactive Dashboard (`/custom/proxy-guard/ui`):
```bash
curl -X POST http://127.0.0.1:3128/custom/proxy-guard/proxies/add \
  -H "Content-Type: application/json" \
  -d '{"url": "http://user:pass@pr.oxylabs.io:7777#US", "name": "oxylabs-1"}'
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
  - `proxy-guard__remove_upstream_proxy`: Remove an upstream proxy by ID.
  - `proxy-guard__set_rotation_strategy`: Set rotation strategy (`round_robin`, `sticky_session`, `lowest_failures`, `random`).
  - `proxy-guard__generate_script`: Output ready-to-run automation interceptors.
  - `proxy-guard__get_metrics`: View real-time bandwidth and dollar savings.
  - `proxy-guard__get_request_logs`: Query live intercepted request audit logs and request reduction percentages.
  - `proxy-guard__configure_rules`: Toggle categories or add custom whitelist, blacklist, or `add_direct_bypass_domains` split-routing entries.

### Interactive Dashboard UI (`/custom/proxy-guard/ui`)
`proxy-guard` serves a self-contained, zero-CDN HTML dashboard at `/custom/proxy-guard` and `/custom/proxy-guard/ui` (and `/ui` or `/`):
- **Sticky Navigation & `⚡ Actions ▾` Menu**: Switch rotation strategy (`round_robin`, `lowest_failures`, `sticky_session`, `random`), switch default split route (`forward_upstream` / `direct`), toggle 10s auto-refresh, export `/metrics` JSON, reset cumulative metrics, or clear request logs.
- **4 Inline SVG Charts**: Request Disposition Donut (Blocked / Direct / Upstream / Cached), Bandwidth Saved vs. Upstream TX/RX, Per-Pool Traffic Breakdown, and Proxy Pool Health & HTTP 407 Quarantine summary.
- **407 Quarantine Controls, Client IP Audit & Split-Routing Panel**: Shows remaining quarantine TTL per proxy with one-click **Restore** (`POST /proxies/report`), live **Client IP** tracking per request in the Live Intercepted Request Logs table (searchable by host, IP, or action), live category toggles, and quick domain rule creation (`Route to Pool`, `Direct Bypass`, `Block`, `Whitelist`).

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

All 129 automated tests pass with zero warnings, zero `unsafe`, and zero host dependencies.
