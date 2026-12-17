# Proxy Guard & Traffic Optimizer (`v1.69.0`)

> **Native Rust intercepting proxy, multi-tier upstream load balancer, bandwidth optimizer, and isolated MCP server for Toolcase Gateway (`v0.18.1+`).**
> Blocks high-bandwidth bloat, mocks ad/telemetry scripts, split-routes public static CDNs direct, and load-balances paid upstream HTTP/HTTPS/SOCKS5 proxy pools—cutting proxy bandwidth costs by **60% to 95%** per automation flow.

## 1. Problem Statement: Why Does 1 Browser Flow Burn 16 MB to 30 MB?

Automated browser workflows (Playwright, Camoufox, Puppeteer, Selenium), scrapers, and mobile clients routed through paid residential or mobile proxies ($2 – $15 / GB) waste most of their traffic on non-essential assets:

| Traffic Component | Typical Size | Critical for Flow? | Action by Proxy Guard |
| :--- | :--- | :--- | :--- |
| **Browser Background Bloat** (`edgedl.me.gvt1.com` Widevine, `openh264`, auto-update) | **9 MB – 20 MB** | No | **Blocked (`204 No Content`)** |
| **Heavy Video & Media** (`.mp4`, `.webm`, hero streams, HTTP media guard) | **5 MB – 25 MB** | No | **Blocked (`204 No Content`)** |
| **Analytics & Tag Managers** (GTM, GA4, Meta Pixel) | **500 KB – 1.5 MB** | No | **Mocked (Harmless Stub JS)** |
| **Session Recording** (Hotjar, Microsoft Clarity, FullStory) | **1 MB – 3 MB** | No | **Blocked (`204` / Dropped WS)** |
| **Error Telemetry** (Sentry, Datadog RUM, New Relic) | **300 KB – 1 MB** | No | **Blocked (Empty JSON / `204`)** |
| **Custom Web Fonts** (`.woff2`, `.woff`, `.ttf`) | **800 KB – 2 MB** | No | **Blocked (`204 No Content`)** |
| **Public Static JS/CSS CDNs** (`static.xx.fbcdn.net`, `js.stripe.com`, `add_direct_bypass_domains`) | **1 MB – 8 MB** | **Yes** | **Split-Routed DIRECT (`BypassDirect` — 0 GB paid proxy, TLS & Dual-Tier LRU cache intact)** |
| **Core HTML & Essential JSON APIs** (auth, checkout, app endpoints) | **50 KB – 500 KB** | **Yes** | **Forwarded to Upstream Proxy Pool** |

A flow that previously consumed **16 MB – 30 MB** drops to **< 1 MB – 6 MB**, saving **60% to 95%** of paid proxy data while improving page-load latency.

### RESI-Only Optimization & `#resi-efficiency` Telemetry (`v1.69.0+`)

- **Metered-Pool Scoped Blocking (`resi_only_optimization: true`)**: Bandwidth-saving blocks (`Block204`, `MockScript`, Layer-2 streaming MIME Guard, and `TunnelBudgetPolicy`), `bytes_saved` / `resi_bytes_saved` / `resi_cost_saved_usd` counters, and routine request-log writes (`LEASE`, `Report OK`, `Forwarded (Upstream)`) apply **exclusively** when traffic routes through metered residential/mobile pools (`residential`, `resi`, `mobile`, `bifrost`, `oxylabs`).
- **Unthrottled Unmetered Static/VPN Pools**: Traffic routed over flat-rate `static_ip`, `static_isp`, `vpn`, or `datacenter` pools bypasses heavy-content blocks and routine log churn so full media/CDN payloads load untouched without inflating residential USD savings, while still recording accurate per-pool `pool_stats` TX/RX bytes and surfacing genuine upstream errors (`407`, `502`, `404`).
- **Dedicated RESI Metrics & UI Panel**: `GET /custom/proxy-guard/metrics` exposes `resi_only_optimization: true`, `resi_bytes_saved`, `gb_resi_saved`, `resi_upstream_bytes`, `gb_resi_upstream_used`, `resi_data_reduction_percentage`, and `resi_cost_saved_usd`, rendered live in the `#resi-efficiency` (**RESI Used vs. RESI Saved**) dashboard panel.

## 2. Clean Architecture & Source Layout (`v1.69.0`)

`proxy-guard` is written in **100% safe Native Rust** (zero `unsafe`, static musl binary support, `< 800` LOC per file) organized along Clean Architecture boundaries:

```text
modules/proxy-guard/
├── Cargo.toml                  # Crate manifest (v1.69.0)
├── module.json                 # Declarative gateway manifest, SQLite schema & 17 MCP tools
├── run.sh                      # Precompiled binary launcher for stdio-stream & daemon modes
├── proxy-guard                 # Prebuilt static release binary
├── config.example.json         # Split-routing & upstream pool configuration template
├── src/
│   ├── domain/                 # Pure entities, value objects, parsers & validation
│   │   ├── proxy.rs            # UpstreamProxy entity, 407 quarantine, 429/403 cooldowns
│   │   ├── proxy_parser.rs     # HTTP/HTTPS/SOCKS5 URI & pasted `curl -x` snippet parser
│   │   ├── proxy_region.rs     # Auto-region detection (NA / EU / APAC) & region_only rules
│   │   ├── proxy_sticky.rs     # Sticky session username template engine (Bifrost, Oxylabs, custom)
│   │   ├── proxy_range.rs      # Host/IP range expander (na[1-2], v150-159, 192.0.2.150-159)
│   │   ├── proxy_structured.rs # 4-field structured proxy builder & normalizer
│   │   ├── proxy_update.rs     # Single & atomic batch proxy patch entities
│   │   ├── provider.rs         # Fixed-provider RESI allowlist & provider normalization
│   │   ├── rules.rs            # Split-routing domain rules (Reject / Direct / Pool)
│   │   └── metrics.rs          # Cumulative & per-pool bandwidth/cost telemetry
│   ├── ports.rs                # Inbound & outbound trait contracts
│   ├── service/                # Application orchestrator, circuit breaker, quota & report dedup
│   ├── rules_engine/           # Deterministic matcher (exact > suffix > catalog > default_route)
│   │   └── catalog/            # Static catalogs: advertising, analytics, browser_noise, media_fonts
│   ├── http_cache/             # Opt-in Dual-Tier bounded LRU HTTP/HTTPS cache (RFC 9110)
│   ├── request_optimizer/      # Tracking query stripper, hop-by-hop sanitizer & compression headers
│   ├── proxy_pool/             # Multi-tier upstream pool & 8 rotation strategies
│   │   ├── bandit_ewma.rs      # Cost-Aware UCB Bandit (`cost_bandit`) & P2C Peak-EWMA (`p2c_peak_ewma`)
│   │   ├── provider_rr.rs      # Provider-aware smart Round-Robin (`v1.64.0+`)
│   │   ├── sticky.rs           # 10m TTL sticky affinity & single-gateway session rotation failover
│   │   ├── group.rs            # Group/Range proxy materializer & per-host failure isolation
│   │   ├── lease_affinity.rs   # Per-client/provider lease affinity & client block tracking
│   │   └── exit_ip_cache.rs    # Cached exit-IP & geo metadata resolver
│   ├── proxy_server/           # Dual-protocol `:3128` HTTP/CONNECT + SOCKS5/UDP listener
│   │   ├── auth_routing.rs     # Username DSL (`<pool>~<CC>~<session>~<provider>~clean|~rr`)
│   │   ├── hedged_dial.rs      # Happy-Eyeballs IPv4/IPv6 & backup-upstream hedged dialing
│   │   ├── sni_peek.rs         # Multi-record Post-Quantum TLS ClientHello SNI inspection (zero MITM)
│   │   ├── splice.rs           # Linux kernel poll / zero-copy TCP pipe splicing
│   │   ├── splice_tls.rs       # Prewarmed upstream HTTPS proxy TLS tunnel pooling
│   │   ├── socks5.rs           # Inbound/outbound SOCKS5 CONNECT + prewarmed pool (`RFC 1928/1929`)
│   │   ├── socks5_udp.rs       # Full SOCKS5 `UDP ASSOCIATE` relay & codec
│   │   └── http_media_guard.rs # Content-Type / byte-budget streaming media guard
│   ├── script_generator/       # Playwright (TS/Py), Camoufox tiered pool, Puppeteer, mitmproxy
│   ├── storage/                # Gateway SQLite (`mod_proxy_guard__*`) + file fallback + ZIP debug logs
│   ├── ui/                     # Zero-CDN embedded dark-theme dashboard & inline SVG charts
│   ├── handlers/               # HTTP REST routes, OpenAI `/v1/chat/completions`, MCP schema adapter
│   └── mcp/                    # JSON-RPC 2.0 Streamable HTTP & MCP tool execution adapter
└── tests/                      # 22 integration test suites + unit tests (zero warnings)
```

Detailed companion guides in the repository root:
- `docs/PROXY_GUARD_INTEGRATION.md` — End-to-end gateway and service integration patterns
- `docs/PROXY_GUARD_API_PAYLOAD_REFERENCE.md` — Full JSON request/response payload schemas
- `docs/PLAYWRIGHT_INTEGRATION.md` — Playwright & Camoufox browser recipes

## 3. Deployment Modes & `:3128` Daemon Isolation

### Mode A: Dedicated `:3128` HTTP / HTTPS CONNECT / SOCKS5 Proxy Daemon

`proxy-guard` exposes a single dual-protocol listener on port `3128` that auto-detects **HTTP/1.1**, **HTTPS `CONNECT`**, and **inbound SOCKS5 (`CONNECT` + `UDP ASSOCIATE`, RFC 1928/1929)** on the same port, while supporting upstream `http://`, `https://` (TLS-encrypted proxy tunnels such as Enzonic / Surfshark), `socks5://`, and `socks5h://` gateways.

**Listener Process Isolation (`v1.68.1+`)**:
- When launched explicitly with `--proxy-port 3128` (for example via `proxy-guard-proxy.service` under `systemd` with `RLIMIT_NOFILE=65536`), `proxy-guard` fails fast with `exit(1)` if port `3128` is already bound so `systemd` surfaces bind conflicts immediately, and watches its own binary inode (`BinaryIdentityWatcher`) for zero-downtime hot-reload on binary upgrades.
- Ephemeral `stdio-stream` worker processes spawned by `toolcase-gateway` for REST/MCP calls automatically skip binding `:3128`, eliminating background port-stealing races while sharing live state through SQLite (`gateway.db` `mod_proxy_guard__*` tables).

```bash
# Run dedicated intercepting proxy daemon on :3128
./proxy-guard --proxy-port 3128 --strategy cost_bandit
```

**Inbound `:3128` Routing DSL (`Proxy-Authorization` / SOCKS5 Username & Headers)**:

```bash
# Default pool rotation (password required whenever Public Proxy Password is set)
curl -x "http://auto:<PROXY_PASSWORD>@127.0.0.1:3128" https://api.ipify.org?format=json

# Inbound SOCKS5h with country + sticky session affinity
curl -x "socks5h://~US~worker1:<PROXY_PASSWORD>@127.0.0.1:3128" https://api.ipify.org

# Bare 2-letter ISO country routing (excludes region_only gateways)
curl -x "http://us:<PROXY_PASSWORD>@127.0.0.1:3128" https://api.ipify.org

# Regional routing (selects NA / EU / APAC gateways when no country is required)
curl -x "http://region-NA:<PROXY_PASSWORD>@127.0.0.1:3128" https://api.ipify.org

# Pool + Country + Sticky Session + Fixed RESI Provider
curl -x "http://residential~US~museacc1~meta:<PROXY_PASSWORD>@127.0.0.1:3128" https://api.ipify.org

# Dynamic Clean tiering (Static IP -> top-5% Residential RR overflow)
curl -x "http://~US~worker1~domain~clean:<PROXY_PASSWORD>@127.0.0.1:3128" https://example.com
curl -x "http://auto:<PROXY_PASSWORD>@127.0.0.1:3128" -H "X-Proxy-Dynamic-Clean: true" https://api.ipify.org

# Per-request forced Round-Robin rotation
curl -x "http://rr-US:<PROXY_PASSWORD>@127.0.0.1:3128" https://api.ipify.org
curl -x "http://auto:<PROXY_PASSWORD>@127.0.0.1:3128" -H "X-Proxy-Round-Robin: true" https://api.ipify.org

# Pin to a specific registered proxy ID
curl -x "http://id-<PROXY_ID>:<PROXY_PASSWORD>@127.0.0.1:3128" https://api.ipify.org
```

**Data-Plane Performance & Access Control Hardening**:
- **Zero-Copy Tunneling & Prewarmed Pools (`v1.66.0`–`v1.68.0`)**: Uses Linux `poll`/`splice` zero-copy kernel pipe forwarding, prewarmed TLS & SOCKS5 upstream pools, Happy-Eyeballs hedged dialing, and multi-record Post-Quantum TLS `ClientHello` SNI inspection without MITM certificate injection.
- **Public Proxy Password & Loopback Self-Test (`v1.67.1+`)**: Enforces `407 Proxy Authentication Required` on `:3128` when `proxy_password` / `PROXY_GUARD_PROXY_PASSWORD` is configured, while automatically resolving `<PROXY_PASSWORD>` placeholders during loopback Dashboard `Test Module Proxy` probes.
- **Client IP Allowlist (`client_ip_allowlist` / `PROXY_GUARD_CLIENT_IP_ALLOWLIST`)**: Enforces exact IPv4/IPv6 and CIDR (`/0..=32`, `/0..=128`, including IPv4-mapped IPv6) checks immediately at TCP `accept()`.
- **RESI Fixed-Provider Allowlist (`resi_allowed_providers` / `PROXY_GUARD_RESI_ALLOWED_PROVIDERS`)**: Restricts paid residential (`RESI`) proxies exclusively to approved provider tags (e.g., `["meta", "domain"]`), automatically falling back to `static_ip` / `datacenter` when unapproved or omitted.
- **Per-Proxy Concurrency Cap & Automatic Quarantine/Failover**: Enforces RAII `max_concurrent_per_proxy` slot limits, places rate-limited (`429` / `403`) proxies in a **60s cooldown**, quarantines `407` auth failures for **300s**, and rotates single-gateway residential session tokens automatically on mid-flow upstream errors (`v1.68.0`).

### Mode B: Multi-Proxy Pool, 8 Rotation Strategies & Auto-Region Gateways

Configure the active rotation strategy globally via Dashboard, `POST /custom/proxy-guard/proxies/strategy`, `PROXY_GUARD_ROTATION_STRATEGY`, or MCP `set_rotation_strategy`, or override per request via `X-Proxy-Strategy`:

| Strategy ID | Selection Logic & Best Use Case |
| :--- | :--- |
| `cost_bandit` | **Cost-Aware UCB Bandit (`v1.66.0+`)**: Balances proxy $/GB cost tier (`static_ip` / `datacenter` before `residential`), EWMA latency, and empirical success rate with bounded exploration. Recommended production default. |
| `p2c_peak_ewma` | **Power-of-Two-Choices Peak-EWMA (`v1.66.0+`)**: Samples two healthy candidates and picks the lower Peak-EWMA latency × active-inflight load score for high-concurrency bursts. |
| `dynamic_clean` | **Tiered Cleanliness (`StaticIp` → Top-5% `Residential` RR)**: Prefers clean, non-saturated `static_ip` proxies by `success_rate_bps`; overflows to top-500-bps `residential` proxies in strict Round-Robin. |
| `clean_strict` | **Strict Clean Tier**: Selects only proxies meeting high cleanliness / zero-cooldown thresholds without degrading to lower-reputation fallbacks. |
| `round_robin` | **Provider-Aware Smart Round-Robin (`v1.64.0+`)**: Interleaves distinct upstream providers and subnets evenly so consecutive requests do not hit adjacent IPs on the same provider. |
| `sticky_session` | **Sticky 10m Auto-Rotate (`600s` TTL)**: Pins a `session_id` (or country/pool slot) to one upstream IP for 10 minutes, rotating automatically upon TTL expiry or upstream failure. |
| `lowest_failures` | Routes strictly through the healthy proxy with the lowest cumulative failure count and active load. |
| `random` | Uniform random selection across healthy, non-quarantined candidates matching the filter. |

**Auto-Region HTTPS & Regional Gateway Parsing (`v1.67.0+`)**:
- Passing an `https://` proxy URL or pasting a full `curl -x "https://user:pass@na1.px.enzonic.com:21403" ...` command to `POST /proxies/add` or MCP `add_upstream_proxy` automatically preserves `protocol = "Https"` and detects regional gateway prefixes (`na1` → `region: "NA"`, `eu1` → `region: "EU"`, `ap1`/`sg` → `region: "APAC"`) with `region_only = true` and `country = null`.
- **Strict No-Country Isolation**: `region_only = true` proxies are **never** returned when a caller explicitly requests an ISO country (such as `country = "US"` or `country = "FR"`), preventing multi-country regional gateways from polluting country-pinned flows. They are automatically eligible whenever `country` is omitted (or filtered explicitly via `region = "NA"` / `region = "EU"`).

**Sticky Session Username Templates & Active Preview Badges (`v1.68.2+`)**:
- Built-in presets for **Bifrost** (`-country-{country}-session-{session_id}-ttl-{ttl_secs}`), **Oxylabs** (`-cc-{country}-sessid-{session_id}-sesstime-{ttl_mins}`), **DataImpulse**, and custom templates supporting `{base_user}`, `{country}`, `{COUNTRY}`, `{session_id}`, `{ttl_secs}`, and `{ttl_mins}`.
- The Dashboard Add/Edit forms highlight active presets with a live `✓ Active Template: <pattern> · TTL <N>s` preview pill and render `Sticky · <TTL>s` badges in the Upstream Proxy Pool table.

## 4. Separate Isolated Per-Module MCP Server (`toolcase-gateway v0.17.0+` / `v0.18.1+`)

`proxy-guard` runs as its own **isolated, zero-leakage MCP server** (`serverInfo.name = "toolcase-gateway/proxy-guard"`) compliant with MCP specifications **`2024-11-05`**, **`2025-03-26`**, **`2025-06-18`**, and **`2025-11-25`** (JSON-RPC 2.0 single & batch requests, notifications `202 Accepted`, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`).

### MCP Transport Endpoints

| Transport Mode | Endpoint / Command | Tool Naming & Scope |
| :--- | :--- | :--- |
| **Isolated Streamable HTTP (Recommended)** | `POST /mcp/proxy-guard` (`DELETE /mcp/proxy-guard` returns `204`) | **Unprefixed** (`health` via `test_proxy`, `get_next_proxy`, etc.); zero `gateway_*` or sibling module leakage |
| **Isolated Legacy SSE** | `GET /mcp/proxy-guard/sse` + `POST /mcp/proxy-guard/messages?sessionId=<uuid>` | **Unprefixed**; SSE `sessionId` cryptographically bound to `proxy-guard` (`403` on cross-module reuse) |
| **Headerless Web-Client Path-Token** | `POST /mcp/proxy-guard/t/<TOKEN>` and `GET /mcp/proxy-guard/t/<TOKEN>/sse` | **Unprefixed**; ideal for web MCP clients that cannot set custom headers (`/t/[MASKED]` in logs) |
| **Direct Standalone Module MCP** | `POST /custom/proxy-guard/mcp` (`GET /custom/proxy-guard/tools/list`) | **Unprefixed** (`serverInfo.name = "proxy-guard"`); handled directly by `proxy-guard` binary |
| **Local IDE `stdio` CLI** | `toolcase-gateway --mcp --module proxy-guard` | **Unprefixed** over `stdin`/`stdout` |
| **Global Gateway MCP (Multi-Module)** | `POST /mcp` and `GET /mcp/sse` | **Prefixed** (`proxy-guard__<tool_name>`) alongside other enabled gateway modules |

### Authentication & Defense-in-Depth MCP Security (`v0.18.1+`)

1. **Least-Privilege Per-Module Tokens (`GW_MCP_MODULE_KEYS` / `GW_MCP_KEY_PROXY_GUARD`)**:
   - Configure a token scoped exclusively to `proxy-guard` in `toolcase-gateway/.env`:
     ```ini
     GW_API_KEY=tc_global_admin_secret
     GW_MCP_KEY_PROXY_GUARD=pg_mcp_least_privilege_secret
     # Or comma-separated for multiple modules:
     # GW_MCP_MODULE_KEYS=proxy-guard:pg_mcp_least_privilege_secret,muse-ai:muse_secret
     GW_TRUST_LOOPBACK=true
     GW_MCP_ALLOWED_ORIGINS=https://gateway.genrostore.com
     ```
   - Verified in fixed-iteration constant time (`constant_time_eq`). Presenting `GW_MCP_KEY_PROXY_GUARD` on global `/mcp`, `/api/v1/*`, or any sibling module (`/mcp/muse-ai`) fails closed with **`HTTP 403 Forbidden`**.
2. **Direct Loopback vs. External Reverse-Proxy Guard (`GW_TRUST_LOOPBACK=true`)**:
   - Direct local processes on `127.0.0.1` / `::1` without reverse-proxy headers (`Cf-Connecting-Ip`, `Cf-Ray`, `X-Forwarded-For`, `Forwarded`) can call `/mcp/proxy-guard` and `/custom/proxy-guard/*` without bearer headers when `GW_TRUST_LOOPBACK=true`, whereas all Cloudflare Tunnel / external requests strictly require `Authorization: Bearer <TOKEN>`, `X-API-Key: <TOKEN>`, or `/mcp/proxy-guard/t/<TOKEN>`.
3. **DNS-Rebinding `Origin` Guard & Input Validation**:
   - Non-loopback browser `Origin` headers not listed in `GW_MCP_ALLOWED_ORIGINS` are rejected with `HTTP 403 Forbidden`.
   - Unsupported `MCP-Protocol-Version` headers return `HTTP 400 Bad Request`.
   - All `tools/call` arguments enforce JSON Schema required/type checks, recursive NUL-byte (`\0`) rejection (`-32602`), and SSRF validation on outbound probe URLs.

### IDE & Agent Configuration Examples

**Claude Desktop / Cursor / Windsurf (Remote Streamable HTTP with Scoped Token)**:

```json
{
  "mcpServers": {
    "proxy-guard": {
      "type": "streamable-http",
      "url": "https://gateway.genrostore.com/mcp/proxy-guard",
      "headers": {
        "Authorization": "Bearer pg_mcp_least_privilege_secret"
      }
    }
  }
}
```

**Headerless Web MCP Connector (Path-Token URL)**:

```text
https://gateway.genrostore.com/mcp/proxy-guard/t/pg_mcp_least_privilege_secret
```

**Local CLI `stdio` Mode**:

```json
{
  "mcpServers": {
    "proxy-guard": {
      "command": "/home/ubuntu/toolcase-gateway/target/release/toolcase-gateway",
      "args": ["--mcp", "--module", "proxy-guard"]
    }
  }
}
```

**cURL Streamable HTTP Verification (`2025-11-25`)**:

```bash
# 1. Initialize isolated proxy-guard MCP session
curl -sS -X POST http://127.0.0.1:20129/mcp/proxy-guard \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer pg_mcp_least_privilege_secret" \
  -d '{
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
      "protocolVersion": "2025-11-25",
      "capabilities": {},
      "clientInfo": { "name": "mcp-verify", "version": "1.0.0" }
    }
  }'

# 2. Call unprefixed get_next_proxy tool
curl -sS -X POST http://127.0.0.1:20129/mcp/proxy-guard \
  -H "Content-Type: application/json" \
  -H "MCP-Protocol-Version: 2025-11-25" \
  -H "Authorization: Bearer pg_mcp_least_privilege_secret" \
  -d '{
    "jsonrpc": "2.0",
    "id": 2,
    "method": "tools/call",
    "params": {
      "name": "get_next_proxy",
      "arguments": { "country": "US", "dynamic_clean": true, "mask_credentials": true }
    }
  }'
```

### Complete 17-Tool MCP Catalog

On `/mcp/proxy-guard` and `/custom/proxy-guard/mcp`, call tools by their **unprefixed** name below (on global `/mcp`, prefix with `proxy-guard__`):

| Tool Name | Required Args | Key Optional Parameters | Description |
| :--- | :--- | :--- | :--- |
| `get_next_proxy` | *(none)* | `country`, `region`, `pool`, `tag`, `session_id`, `provider`, `strategy`, `dynamic_clean`, `round_robin`, `preferred_id`, `exclude_ids`, `protocol`, `mode`, `mask_credentials` | Leases the next healthy upstream proxy (or `:3128` module proxy config) with Playwright/Camoufox snippets. Excludes `region_only` gateways whenever `country` is set. |
| `list_upstream_proxies` | *(none)* | *(none)* | Lists all registered upstream proxies with masked credentials, pool/region/country tags, active concurrency, cooldowns, and health scores. |
| `add_upstream_proxy` | *(none)* | `url`, `proxies`, `protocol`, `server_address`, `port`, `account`, `password`, `name`, `country`, `region`, `region_only`, `auto_region`, `pool_name`, `sticky_session`, `tags` | Registers single or bulk proxies via URI, pasted `curl -x` command, or 4-field JSON, including auto-detected `https://` regional gateways (`na1`/`eu1`). |
| `update_upstream_proxy` | `id` | `name`, `url`, `protocol`, `server_address`, `port`, `account`, `password`, `country`, `region`, `region_only`, `pool_name`, `tags`, `sticky_session`, `enabled`, `reset_health` | Updates an existing proxy record in place while preserving historical telemetry unless `reset_health: true` is passed. |
| `batch_update_proxies` | *(none)* | `ids`, `updates`, `protocol`, `port`, `account`, `password`, `country`, `region`, `region_only`, `pool_name`, `tags`, `weight`, `enabled`, `reset_health` | Atomically updates shared fields across `ids` or per-record patches via `updates` array. |
| `remove_upstream_proxy` | *(none)* | `id`, `ids` | Removes a single proxy by `id` or bulk-deletes multiple proxies via `ids`. |
| `range_check_proxies` | *(none)* | `url`, `protocol`, `server_address`, `port`, `account`, `password`, `country`, `region`, `region_only`, `pool_name`, `tags`, `add_healthy`, `round_robin`, `timeout_secs` | Expands host/IP ranges (`na[1-2].px.enzonic.com:21403`, `v150-159`, `192.0.2.150-159`), probes exit IPs concurrently, and optionally imports healthy endpoints. |
| `test_proxy` | *(none)* | `id`, `url`, `country`, `region`, `target_url`, `timeout_secs`, `record_health` | Executes a live SSRF-protected connectivity probe through a specific proxy ID, ad-hoc URL, or next pool candidate, returning HTTP status, latency, exit IP, and geo region. |
| `set_rotation_strategy` | `strategy` | *(none)* | Sets active pool strategy (`cost_bandit`, `p2c_peak_ewma`, `dynamic_clean`, `clean_strict`, `round_robin`, `sticky_session`, `lowest_failures`, `random`). |
| `evaluate_url` | `url` | `method`, `resource_type` | Evaluates how the rules engine handles a URL (`Block`, `Mock`, `BypassDirect`, or `ForwardUpstream`) and estimates saved bytes/USD. |
| `optimize_flow` | `requests` | *(none)* | Analyzes a batch of HTTP URLs or HAR 1.2 entries and computes total request reduction, saved MB, and USD savings. |
| `configure_rules` | *(none)* | `block_analytics`, `block_ads`, `block_telemetry`, `block_media`, `block_fonts`, `cost_per_gb_usd`, `add_whitelist_domains`, `add_blocked_domains`, `add_direct_bypass_domains`, `add_pool_routes`, `default_route`, `cache`, `resi_allowed_providers` | Updates blocking categories, `BypassDirect` split-routing domains, named pool routes, Dual-Tier LRU cache settings, and RESI provider allowlists. |
| `generate_script` | `target` | *(none)* | Generates ready-to-run zero-bloat interceptor code for `playwright` (`playwright_ts` / `playwright_py`), `puppeteer`, or `mitmproxy`. |
| `get_metrics` | *(none)* | *(none)* | Returns cumulative and per-pool request counts, blocked/cached ratios, upstream TX/RX bytes, saved bytes, and USD saved. |
| `get_request_logs` | *(none)* | `limit` | Returns recent intercepted request audit entries (disposition, client IP, pool/proxy used, latency, bytes saved). |
| `chat` | *(none)* | `messages`, `prompt` | OpenAI-compatible natural-language assistant for querying pool health, savings metrics, or URL disposition. |
| `list_models` | *(none)* | *(none)* | Lists OpenAI-compatible model identifiers exposed by `proxy-guard`. |

## 5. HTTP REST API Reference (`/custom/proxy-guard/*`)

When mounted inside `toolcase-gateway` (`http://127.0.0.1:20129/custom/proxy-guard`), the module exposes the following HTTP endpoints:

| Method & Path | Purpose |
| :--- | :--- |
| `GET /health` | Liveness & crate version check (`{"status":"healthy","module":"proxy-guard","version":"1.69.0"}`) |
| `GET /ui` | Self-contained zero-CDN Interactive Dashboard HTML |
| `GET, POST /config` | Read or update module configuration (`proxy_password`, `client_ip_allowlist`, `max_concurrent_per_proxy`, `resi_allowed_providers`, `upstream_proxy_pool`) |
| `GET, POST /module-proxy` | Build 4-field `:3128` client credentials (`server_address`, `port`, `account`, `password`), `socks5_proxy`, `local_url`, and `ssh_tunnel` |
| `GET /proxies/list` | List all upstream proxies with masked credentials, `Sticky · <TTL>s` template info, region/country tags, and health counters |
| `POST /proxies/add` | Add one or multiple upstream proxies (URI, `curl -x` snippet, or 4-field payload; auto-detects `https://` & `NA`/`EU` `region_only`) |
| `POST /proxies/update` | Edit an existing proxy record by `id` (alias: `/proxies/edit`) |
| `POST /proxies/batch-update` | Batch-update shared or per-ID proxy fields atomically (alias: `/proxies/update-batch`) |
| `POST /proxies/remove` | Delete one (`id`) or multiple (`ids`) proxies (alias: `/proxies/remove-batch`) |
| `POST /proxies/range-check` | Expand host/IP ranges, probe exit IPs concurrently, and optionally register healthy proxies |
| `GET, POST /proxies/next` | Lease next proxy according to active/overridden strategy, country, region, session, and provider (alias: `/proxies/lease`) |
| `POST /proxies/strategy` | Update global rotation strategy (`cost_bandit`, `p2c_peak_ewma`, `dynamic_clean`, `clean_strict`, `round_robin`, `sticky_session`, `lowest_failures`, `random`) |
| `POST /proxies/report` | Report upstream outcome (`success`, `status_code: 429\|403\|407`, `latency_ms`) for circuit-breaker cooldown & bandit scoring (alias: `/proxies/feedback`) |
| `GET, POST /proxies/test` | Run live SSRF-protected connectivity & exit-IP probe on a proxy ID, ad-hoc URL, or pool candidate |
| `POST /proxies/test-all` | Probe all enabled proxies (or filtered country/group) concurrently |
| `POST /proxies/restore-all` | Clear active `429`/`403` cooldowns and `407` quarantines across all proxies |
| `POST /evaluate` | Evaluate URL disposition (`Block`, `Mock`, `BypassDirect`, `ForwardUpstream`) |
| `POST /optimize-flow` | Batch-analyze HTTP request list or HAR 1.2 log for bandwidth & USD savings |
| `GET, POST /rules` | Inspect or update blocking categories, split-routing domains, and Dual-Tier HTTP cache rules |
| `POST /cache/clear` | Flush the in-memory HTTP response cache |
| `GET /metrics` & `POST /metrics/reset` | Read or reset cumulative & per-pool traffic telemetry |
| `GET /logs`, `GET /logs/files`, `POST /logs/clear` | Query live audit logs, download rotated ZIP debug logs, or clear logs |
| `GET /scripts/<target>` | Download generated interceptor script (`playwright-ts`, `playwright-py`, `puppeteer`, `mitmproxy`) |
| `GET /v1/models` & `POST /v1/chat/completions` | OpenAI-compatible model listing and chat completion endpoints |

## 6. Interactive Dashboard UI (`/custom/proxy-guard/ui`)

- **Module Proxy Connection & Tool Setup Card**: Protocol toggle (`http` / `socks5`), **Dynamic Clean** & **Round-Robin** switches, copyable 4-field credentials, `Set Password` / `Client IP Allowlist` / `Max Concurrent` controls, target switcher (`Direct Origin`, `127.0.0.1`, `Copy SSH Tunnel`), loopback-aware `Test Module Proxy` button (`v1.67.1+`), and 1-click code tabs (`4-Field Apps`, `Playwright TS`, `Playwright Py`, `Puppeteer`, `Camoufox`, `requests / httpx`, `cURL & Env`).
- **Country & Regional Grouping**: Collapsible country and regional headers (`US`, `JP`, `NA (Region)`, `EU (Region)`), per-group **Select All**, **Test Group** parallel probing, and 1-click **"Use in Module Proxy"** pinning.
- **Sticky Template Active Preview (`v1.68.2+`) & Range Import**: Quick-Add and Edit modals highlight active sticky presets (`✓ Active Template: <pattern> · TTL <N>s`), render `Sticky · <TTL>s` and `Group · N IPs` badges in the pool table, and support bulk edit/delete.
- **Real-Time SVG Telemetry**: Request Disposition Donut, Bandwidth Saved vs. Upstream TX/RX, Per-Pool Traffic Attribution, and Pool Health status with live cooldown countdowns and 1-click **Restore**.

## 7. Build, Verification & Quality Gates

```bash
cd modules/proxy-guard
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --locked
```

All 22 integration test suites and unit tests pass with zero warnings, zero `unsafe` blocks, and full SonarCloud quality-gate compliance.
