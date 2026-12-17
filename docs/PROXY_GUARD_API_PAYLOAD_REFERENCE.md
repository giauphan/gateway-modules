# Proxy Guard & Multi-Proxy API Payload Reference

> **Comprehensive API Reference & Request/Response Payload Specifications for `proxy-guard` (v1.69.0).**
> Covers REST endpoints, query parameters, JSON payloads, Toolcase Gateway `gateway.db` persistence (`mod_proxy_guard__*` tables), auto-detection rules, dashboard UI, and MCP tool arguments.

---

## Table of Contents
1. [Endpoint Quick Reference](#1-endpoint-quick-reference)
2. [Proxy Selection: `POST` & `GET /proxies/next`](#2-proxy-selection-post--get-proxiesnext)
   - [Request Payload Schema](#21-request-payload-schema)
   - [Field Specifications & Behaviors](#22-field-specifications--behaviors)
   - [Country Matching, Dynamic Adaptation & Fail-Closed Rules](#23-country-matching-dynamic-adaptation--fail-closed-rules)
   - [Response Payload Schema](#24-response-payload-schema)
   - [Client Integration Examples](#25-client-integration-examples)
3. [Proxy Registration: `POST /proxies/add`](#3-proxy-registration-post-proxiesadd)
   - [Single Proxy Payload](#31-single-proxy-payload)
   - [Batch Proxies Payload](#32-batch-proxies-payload)
   - [Supported Proxy URL Formats](#33-supported-proxy-url-formats)
   - [Automatic Username Country Parsing & `-cc-<country>` Injection](#34-automatic-username-country-parsing---cc-country-injection)
4. [Proxy Management & Module Configuration Endpoints](#4-proxy-management--module-configuration-endpoints)
   - [`GET /proxies/list`](#41-get-proxieslist)
   - [`POST /proxies/remove`](#42-post-proxiesremove-alias-post-proxiesremove-batch)
   - [`POST /proxies/strategy`](#43-post-proxiesstrategy)
   - [`POST /proxies/report`](#44-post-proxiesreport)
   - [`GET /module-proxy` & Local `:3128` Routing Auth](#45-get-module-proxy--local-3128-routing-auth-http--inbound-socks5)
   - [`GET` / `POST /config`](#46-get--post-config)
5. [Traffic Optimization & Audit Logs](#5-traffic-optimization--audit-logs)
   - [`GET /logs` & Request Reduction %](#51-get-logs--request-reduction-)
   - [`POST /logs/clear`](#52-post-logsclear)
   - [`GET /metrics` & `POST /metrics/reset`](#53-get-metrics--post-metricsreset)
   - [`POST /evaluate`](#54-post-evaluate)
   - [`POST /optimize-flow`](#55-post-optimize-flow)
6. [MCP (Model Context Protocol) Tool Reference](#6-mcp-model-context-protocol-tool-reference)
7. [Error Codes & Troubleshooting Guide](#7-error-codes--troubleshooting-guide)

---

## 1. Endpoint Quick Reference

All REST endpoints are served via **Toolcase Gateway** under the `/custom/proxy-guard` namespace (e.g. `http://127.0.0.1:28130/custom/proxy-guard/proxies/...` or `https://gateway.example.com/custom/proxy-guard/proxies/...`), or directly via `stdio-stream` JSON-RPC (`{"method":"GET","path":"/proxies/list"}`).

> **Note on Ports (`:28130` vs `:3128`)**: Port `:28130` is the Toolcase Gateway HTTP REST API & Dashboard server. Port `:3128` is strictly the forward **HTTP/HTTPS `CONNECT` & inbound `SOCKS5` proxy listener** (used in `curl -x` or Playwright `proxy.server`), not a REST endpoint server.

| Method | Endpoint Path | Purpose | Request Body / Query |
| :--- | :--- | :--- | :--- |
| **GET** | `/health` | Diagnostic module health check (`{"status": "healthy", "module": "proxy-guard", "version": "1.69.0"}`) | *(none)* |
| **POST** / **GET** | `/module-proxy` | Get 4-field module proxy connection info (`protocol`, `server_address`, `port`, `account`, `password`, `socks5_proxy`), `password_required`, `local_url`, `ssh_tunnel`, & Cloudflare note (alias `/proxy/connection`) | Query `?protocol=http\|socks5&pool=&country=&session_id=&provider=&round_robin=true&dynamic_clean=true&preferred_id=` |
| **GET** / **POST** | `/config` | Read or update module config (`upstream_proxy_pool`, 4-field proxy, `proxy_listener_port`, `proxy_password`, `client_ip_allowlist`, `max_concurrent_per_proxy`, rules, cache) | JSON config fields (`proxy_password: null` clears auth) |
| **POST** / **GET** | `/proxies/next` | Select next upstream proxy with strategy, country, region, pool, & provider filtering | JSON or Query Params |
| **POST** | `/proxies/add` | Register a single proxy (`url` or `server_address`+`port`+`account`+`password`) or batch | JSON (`url`, 4-field object, or `proxies`) |
| **POST** | `/proxies/remove` | Unregister one proxy (`id`) or multiple proxies (`ids`; alias `/proxies/remove-batch`) from the pool | `{"id": "host:port"}` or `{"ids": ["id1", "id2"]}` |
| **POST** | `/proxies/update` | Edit an existing proxy record (`name`, `pool_name`, `protocol`, `server_address`, `port`, `account`, `password`, `country`, `region`, `region_only`, `tags`, `enabled`, `reset_health`; alias `/proxies/edit`) | `{"id": "...", "country": "US", "pool_name": "vip"}` |
| **POST** | `/proxies/batch-update` | Bulk edit multiple selected proxy records (`ids`, `updates`, `pool_name`, `country`, `tags`, `enabled`, `reset_health`; alias `/proxies/update-batch`) | `{"ids": ["id1", "id2"], "pool_name": "static_ip"}` |
| **POST** | `/proxies/range-check` | Expand a host/IP range (`jp-tok-v150-159.prod.surfshark.com:443`, `na[1-2].px.enzonic.com:21403`, `{050-059}`, `[1-10]`, `150..159`), concurrently check reachability/exit IPs, and register as 1 Group Proxy record by default (or `"expand_mode": "list"`) with `round_robin` (alias `/proxies/check-range`) | `{"server_address": "jp-tok-v150-159.prod.surfshark.com:443", "add_healthy": true, "round_robin": true}` |
| **GET** | `/proxies/list` | List all registered proxies with credentials masked | *(none)* |
| **POST** | `/proxies/strategy` | Update global default rotation strategy | `{"strategy": "cost_bandit"}` |
| **POST** | `/proxies/report` | Report proxy health (`success: true` restores/unquarantines; `status_code: 407` triggers 300s quarantine; `status_code: 429\|403` or `rate_limited: true` triggers 60s cooldown) | `{"id": "...", "success": false, "status_code": 429}` |
| **POST** / **GET** | `/proxies/test` | Send a live SSRF-protected test request through a registered proxy `id`, ad-hoc `url`, or next Round-Robin proxy | `{"id": "...", "target_url": "http://api.ipify.org?format=json"}` |
| **POST** / **GET** | `/proxies/test-all` | Concurrently probe all registered (or country/pool-filtered) proxies and update health counters | `{"country": "US", "timeout_secs": 6}` |
| **POST** | `/proxies/restore-all` | Clear 407 quarantine, cooldowns, and failure counts across all registered proxies | *(none)* |
| **GET** | `/ui` or `/` | Interactive HTML dashboard (`GET /custom/proxy-guard` or `/custom/proxy-guard/ui`) with `#resi-efficiency` panel, `⚡ Actions` menu, inline SVG charts, 407 quarantine restore & split-routing editor | *(none)* |
| **GET** | `/logs` | Get recent intercepted request audit trail & reduction % | Query `?limit=50` |
| **POST** | `/logs/clear` | Clear the request audit log buffer | *(none)* |
| **GET** | `/metrics` | Get cumulative bandwidth, RESI-only optimization stats, and dollar savings counters | *(none)* |
| **POST** | `/metrics/reset`| Reset cumulative metrics counters | *(none)* |
| **POST** | `/evaluate` | Test if a single URL will be blocked, mocked, direct-bypassed, or forwarded | `{"url": "...", "method": "..."}` |
| **POST** | `/optimize-flow`| Analyze batch of requests for bandwidth and USD savings | `{"requests": [{"url": "...", "size_bytes": 524288}]}` |
| **GET** / **POST** | `/rules` | Read or update category toggles, whitelist/blocked/direct-bypass domains, named `add_pool_routes`, `default_route`, or `cache` settings | `{"add_pool_routes": [...], "default_route": "direct"}` |
| **POST** | `/cache/clear` | Clear the in-memory bounded HTTP response cache | *(none)* |
| **GET** | `/custom/proxy-guard/scripts/<target>` | Generate ready-to-use client interceptor code (`playwright_ts`, `playwright_py`, `puppeteer_ts`, `mitmproxy_py`) | Path param `<target>` |
| **POST** | `/mcp` | Standalone Streamable HTTP MCP JSON-RPC 2.0 endpoint (`initialize`, `tools/list`, `tools/call`) | JSON-RPC 2.0 single or batch |
| **GET** | `/tools/list` | List all declarative Model Context Protocol (MCP) tools & JSON schemas | *(none)* |
| **POST** | `/tools/call` | Model Context Protocol (MCP) tool execution | `{"name": "...", "arguments": {...}}` |

---

## 2. Proxy Selection: `POST` & `GET /proxies/next`

This is the primary endpoint used by automation runners, web crawlers, and headless browsers (Playwright, Puppeteer) to lease an upstream proxy configuration.

> **Recommendation**: Prefer `POST` with a JSON payload for robust transport across reverse proxies and Cloudflare tunnels. `GET` with query parameters is also fully supported.

### 2.1 Request Payload Schema

```json
{
  "country": "VN",
  "strategy": "cost_bandit",
  "session_id": "worker-profile-42",
  "pool": "residential",
  "tag": "residential",
  "provider": "meta",
  "preferred_id": "proxy.example.com:7777",
  "exclude_ids": ["bad-proxy-1.example.com:8080"]
}
```

#### Field Specifications:

| Field | Type | Required? | Default | Description & Allowed Values |
| :--- | :--- | :---: | :---: | :--- |
| `country` | `string` | Optional | `null` | Two-letter ISO 3166-1 alpha-2 country code (e.g. `"VN"`, `"US"`, `"DE"`, `"SG"`). **Case-insensitive**. Strictly excludes `region_only: true` gateways; fails closed (`404`) if no matching/adaptable healthy proxy exists. |
| `region` | `string` | Optional | `null` | Macro-region filter (`"NA"`, `"EU"`, `"APAC"` / `"AS"`, `"SA"`, `"OC"`, `"AF"`, `"ME"`). Used when `country` is omitted to select regional gateways (`na1`/`eu1`). |
| `strategy` | `string` | Optional | Global pool strategy | Per-request balancing algorithm (`"cost_bandit"`, `"p2c_peak_ewma"`, `"dynamic_clean"`, `"clean_strict"`, `"round_robin"`, `"sticky_session"` / `"sticky_10m"`, `"lowest_failures"`, or `"random"`). |
| `round_robin` | `boolean` | Optional | `false` | When `true`, forces strict `"round_robin"` rotation on every request instead of keeping a sticky, leased, or `dynamic_clean`-pinned proxy (alias: `round_robin_proxy`). |
| `dynamic_clean` | `boolean` | Optional | `false` | When `true`, overrides strategy to `"dynamic_clean"` for this request (prioritizes high-success-rate `static_ip` / Surfshark proxies, then overflows to `residential` round-robin). |
| `client_ip` | `string` | Optional | `null` | Optional client IP address for session-aware load balancing, per-`(client_ip, provider)` failure isolation, and request audit logs. |
| `provider` | `string` | Optional | `null` | Target provider/service scope (aliases: `service`, `target_provider`; e.g. `"meta"`, `"muse"`). Enables per-`(client_ip, provider)` failure isolation and provider-scoped cooldowns. |
| `pool` | `string` | Optional | `null` | Named upstream pool filter (alias: `pool_name`, e.g. `"residential"`, `"static_ip"`). Fail-closed: returns `404` if no healthy proxy matches the named pool. |
| `session_id` | `string` | Optional | `null` | Persistent session key (e.g. user ID, profile name, or UUID). When using `"sticky_session"`, requests with the same `session_id` (or the same pool/country slot when omitted) keep one upstream proxy for the 10-minute window until expiry or failure. |
| `tag` | `string` | Optional | `null` | Filter candidates by tag (e.g. `"static_ip"`, `"residential"`, `"mobile"`, `"datacenter"`). |
| `preferred_id` | `string` | Optional | `null` | Specific proxy ID (usually `host:port` or `host:port:username`) to prefer if healthy. |
| `exclude_ids` | `string[]` \| `string` | Optional | `[]` | Proxy IDs to skip on this selection (accepts a JSON string array on `POST` or comma-separated `exclude_ids` / `exclude_id` query param on `GET`). Useful when retrying immediately after a failed IP. |
| `mode` | `string` | Optional | `"direct"` | Pass `"intercept"` (or `"interceptor": true`) to point `playwright_config` directly at the local Proxy Guard listener (`:3128`) with routing credentials. |

---

### 2.2 Field Specifications & Behaviors

#### `strategy` Options:
1. **`cost_bandit`** (`v1.66.0+`): Cost-Aware UCB Bandit balancing $/GB pool cost tier (`static_ip`/`datacenter` before `residential`), EWMA latency, and empirical success rate.
2. **`p2c_peak_ewma`** (`v1.66.0+`): Power-of-Two-Choices Peak-EWMA latency × active-load selection for high-concurrency traffic bursts.
3. **`round_robin`** (`v1.64.0+`): Provider-aware smart round-robin sequencing requests across providers/subnets evenly. Also supports **1-IP pools**: if only 1 healthy enabled proxy matches the query, `exclude_ids` will reuse it instead of returning `404` (while still failing closed on HTTP 407 quarantine or `>= 3` failures).
4. **`sticky_session`** (aliases: `"sticky"`, `"sticky_10m"`, `"timed_10m"`): Holds 1 proxy IP for a **10-minute (600s)** TTL window (keyed by `session_id`, or automatically keyed by `(pool, country, tag)` when `session_id` is omitted).
5. **`lowest_failures`**: Selects candidate proxy with `min(failure_count)` and ties broken by `max(success_count)`.
6. **`random`**: Uniform selection across eligible candidates.
7. **`dynamic_clean`** (aliases: `"clean_balance"`, `"clean"`, `"static_then_resi"`, or `"dynamic_clean": true`) & **`clean_strict`**:
   - **Tier 1 (`StaticIp` — Surfshark, `static_ip`, `static_isp`, `vpn`, `isp`)**: Selects eligible clean, non-saturated, non-cooldown static proxies ranked by **highest `success_rate_bps()`**, **lowest `failure_count`**, and **lowest active connections**.
   - **Tier 2 (`Residential` — Bifrost, Oxylabs Resi, DataImpulse, Evomi, IPRoyal, `residential`/`resi`)**: Overflows to residential proxies within the top **500 bps (5%) success-rate band** using dedicated **strict Round-Robin**.
   - **Tier 3 (`Other`)**: Graceful fallback to remaining high-success-rate proxies via round-robin (`clean_strict` skips lower-reputation fallbacks).

---

### 2.3 Country Matching, Dynamic Adaptation & Fail-Closed Rules

Proxy Guard uses a deterministic, geo-safe country resolution workflow so geo-fenced automation never leaks requests through a mismatched country IP:

```text
Request Payload: {"country": "VN"}
         │
         ▼
1. Exclude all region_only == true gateways (e.g. na1/eu1 regional endpoints),
   then scan healthy/non-quarantined/non-cooldown candidates for country == "VN"
   or untagged multi-country rotating gateways adaptable to "VN" (-cc-vn, -country-vn, {country})
         │
    ┌────┴──────────────────────────────┐
    │                                   │
[Found >= 1 Exact/Untagged Matches] [0 Exact Matches]
    │                                   │
    │                                   ▼
    │                        Try dynamic username adaptation (`adapt_country("VN")`)
    │                        on multi-country residential gateways in pool
    │                                   │
    │                          ┌────────┴────────┐
    │                    [Adaptable]      [None Adaptable]
    ▼                          ▼                 ▼
2. Apply rotation strategy on VN Candidates   HTTP 404 Fail-Closed
   (cost_bandit / dynamic_clean / sticky)     ("No healthy upstream proxy available
                                               for country 'VN' in pool")
```

1. **Exact Match Prioritization & Regional Isolation (`v1.67.0+`)**: Proxies tagged with `VN` are prioritized first, and `region_only: true` gateways (`na1.px.enzonic.com`, `eu1.px.enzonic.com`) are strictly excluded whenever `country` is specified.
2. **Dynamic Residential Country Adaptation**: Multi-country rotating gateways using `-cc-<iso>`, `_cc_<iso>`, `-country-<iso>`, `-zone-<iso>`, or `{country}` / `{COUNTRY}` templates automatically rewrite their username token to target the requested ISO country.
3. **Strict Geo Fail-Closed (`HTTP 404`)**: If an explicit `country` (or `pool`) is requested and **zero** healthy proxies match or can adapt to that country, Proxy Guard returns `HTTP 404` rather than silently leaking traffic through another country's IP.

---

### 2.4 Response Payload Schema

#### HTTP 200 OK (Proxy Leased Successfully):
```json
{
  "status": "ok",
  "strategy_applied": "lowest_failures",
  "playwright_socks5_bridged": false,
  "proxy": {
    "id": "proxy.example.com:7777:customer-resi_test01-cc-vn",
    "name": "proxy.example.com:7777",
    "protocol": "http",
    "host": "proxy.example.com",
    "port": 7777,
    "auth": {
      "username": "customer-resi_test01-cc-vn",
      "password": "secret_password_here"
    },
    "country": "VN",
    "tags": ["residential"],
    "weight": 1,
    "enabled": true,
    "success_count": 42,
    "failure_count": 0,
    "url": "http://customer-resi_test01-cc-vn:secret_password_here@proxy.example.com:7777"
  },
  "playwright_config": {
    "server": "http://proxy.example.com:7777",
    "username": "customer-resi_test01-cc-vn",
    "password": "secret_password_here"
  },
  "interceptor_server": "http://127.0.0.1:3128",
  "module_proxy": {
    "enabled": true,
    "protocol": "http",
    "server_address": "127.0.0.1",
    "host": "127.0.0.1",
    "port": 3128,
    "account": "~VN~worker-profile-42",
    "username": "~VN~worker-profile-42",
    "password": "x",
    "password_required": false,
    "server": "http://127.0.0.1:3128",
    "http_proxy": "http://~VN~worker-profile-42:x@127.0.0.1:3128",
    "https_proxy": "http://~VN~worker-profile-42:x@127.0.0.1:3128",
    "socks5_proxy": "socks5://~VN~worker-profile-42:x@127.0.0.1:3128",
    "url": "http://~VN~worker-profile-42:x@127.0.0.1:3128",
    "local_url": "http://~VN~worker-profile-42:x@127.0.0.1:3128",
    "ssh_tunnel": "ssh -N -L 3128:127.0.0.1:3128 ubuntu@127.0.0.1",
    "playwright_config": {
      "server": "http://127.0.0.1:3128",
      "username": "~VN~worker-profile-42",
      "password": "x"
    }
  },
  "recommended_launch_args": [
    "--disable-background-networking",
    "--disable-component-update",
    "--disable-default-apps",
    "--no-default-browser-check"
  ],
  "puppeteer_args": [
    "--proxy-server=http://proxy.example.com:7777"
  ]
}
```

#### Field Descriptions:
- **`status`**: `"ok"` when selection succeeds.
- **`strategy_applied`**: The exact strategy evaluated for this lease.
- **`playwright_socks5_bridged`**: `true` when an authenticated `socks5://` upstream proxy was automatically bridged via `http://<interceptor_server>` so Chromium/Firefox/Camoufox can authenticate cleanly.
- **`proxy`**: Full domain entity including health counters and resolved country.
- **`playwright_config`**: Drop-in configuration object directly usable in `playwright.chromium.launch({ proxy: data.playwright_config })`. Pass `mode=intercept` to point `playwright_config.server` at the local HTTP module proxy instead of the raw upstream proxy.
- **`interceptor_server`**: Dynamically resolved `http://<host>:<port>` endpoint for the module's local HTTP/CONNECT & SOCKS5 proxy listener (`3128` by default).
- **`module_proxy`**: Drop-in HTTP/HTTPS/SOCKS5 client & Playwright proxy configuration pointing at `interceptor_server` with embedded routing auth (`<pool>~<CC>~<session>[~<provider>][~clean]` when `session_id` is supplied, or `id-<proxy.id>` otherwise). When `proxy_password` is enabled, `password_required` is `true` and `password` displays `"<PROXY_PASSWORD>"`.
- **`puppeteer_args`**: Drop-in CLI arguments for Puppeteer's `--proxy-server` launch flag.

#### HTTP 404 Not Found (Pool Empty, Unhealthy, or No Country/Pool Match):
```json
{
  "error": "No healthy upstream proxy available for country 'VN' in pool"
}
```

---

### 2.5 Client Integration Examples

#### cURL
```bash
# POST with JSON body via Toolcase Gateway (Recommended)
curl -s -X POST http://127.0.0.1:28130/custom/proxy-guard/proxies/next \
  -H "Content-Type: application/json" \
  -d '{"country": "VN", "strategy": "dynamic_clean", "session_id": "worker-1"}'

# GET with Query Parameters
curl -s "http://127.0.0.1:28130/custom/proxy-guard/proxies/next?country=VN&strategy=round_robin"
```

#### Python (Playwright & Requests)
```python
import requests
from playwright.sync_api import sync_playwright

def get_leased_proxy(country="VN", session_id="task-01"):
    url = "http://127.0.0.1:28130/custom/proxy-guard/proxies/next"
    payload = {
        "country": country,
        "strategy": "dynamic_clean",
        "session_id": session_id,
    }
    resp = requests.post(url, json=payload, timeout=5)
    if resp.status_code == 200:
        return resp.json()["playwright_config"]
    # Fallback to local default proxy if gateway pool is empty
    return {"server": "http://proxy.example.com:7777", "username": "user", "password": "pass"}

with sync_playwright() as p:
    proxy_config = get_leased_proxy("VN", "session-worker-99")
    browser = p.chromium.launch(headless=True, proxy=proxy_config)
    page = browser.new_page()
    page.goto("https://api.ipify.org?format=json")
    print(page.inner_text("pre"))
    browser.close()
```

#### TypeScript / Node.js (Playwright)
```typescript
import { chromium } from 'playwright';

async function fetchProxy(country = 'VN') {
  const res = await fetch('http://127.0.0.1:28130/custom/proxy-guard/proxies/next', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ country, strategy: 'dynamic_clean' }),
    signal: AbortSignal.timeout(15_000),
  });
  if (res.ok) {
    const data = await res.json();
    return data.playwright_config;
  }
  return null;
}

(async () => {
  const proxy = await fetchProxy('VN');
  const browser = await chromium.launch({ headless: true, proxy: proxy || undefined });
  const page = await browser.newPage();
  await page.goto('https://example.com');
  await browser.close();
})();
```

---

## 3. Proxy Registration: `POST /proxies/add`

Registers one or more upstream proxies into the pool. Changes are immediately persisted to Toolcase Gateway SQLite `gateway.db` (`mod_proxy_guard__proxies`) or `.state/proxies.json` in standalone file mode.

### 3.1 Single Proxy Payload

Supports either a combined `url` **or** separate 4-field attributes (`server_address` / `host`, `port`, `account` / `username`, `password`):

```json
{
  "url": "http://customer-resi_test01-cc-vn:pass_with_equals=123@proxy.example.com:7777",
  "name": "oxylabs-vn-residential",
  "country": "VN",
  "tags": ["residential", "premium"]
}
```

Or structured 4-field registration (compatible with the Dashboard Quick-Add form):
```json
{
  "server_address": "proxy.example.com",
  "port": 7777,
  "account": "customer-resi_test01-cc-vn",
  "password": "secret",
  "protocol": "http",
  "country": "VN"
}
```

| Field | Type | Required? | Description |
| :--- | :--- | :---: | :--- |
| `url` | `string` | **Yes*** | Upstream proxy URL or pasted `curl -x` snippet. Supports standard formats, `https://`, `socks5://`, host ranges, and vendor shorthand (*or pass 4-field `server_address` + `port` + `account` + `password`). |
| `server_address`, `port`, `account`, `password` | `string` / `integer` | Optional | Alternative 4-field proxy specification (`host` and `username` aliases supported). |
| `name` | `string` | Optional | Friendly identifier (defaults to `host:port`). |
| `pool_name` | `string` | Optional | Named upstream pool assignment (alias `pool`, e.g. `"residential"`, `"static_ip"`). |
| `country` | `string` | Optional | ISO alpha-2 country code (or `-cc-xx`). Omitted/`null` when `region_only: true`. |
| `region`, `region_only`, `auto_region` | `string` / `boolean` | Optional | Macro-region (`"NA"`, `"EU"`, `"APAC"`, or `"auto"`). Auto-detected from regional hostnames (`na1.px.enzonic.com` -> `region: "NA"`, `region_only: true`, `country: null`, `v1.67.0+`). |
| `tags` | `array[string]`| Optional | Custom categorizations (e.g. `["residential", "mobile"]`). |
| `round_robin` | `boolean` | Optional | Automatically switches pool strategy to `"round_robin"` after registration when `true`. |

#### Response (HTTP 200):
```json
{
  "status": "ok",
  "message": "Proxy registered successfully",
  "id": "proxy.example.com:7777:customer-resi_test01-cc-vn",
  "group_proxy": false,
  "group_size": 1,
  "strategy": "round_robin"
}
```

---

### 3.2 Batch Proxies Payload

Add an array of proxy objects (`url` or structured 4-field `server_address` + `port` + `account` + `password`) or raw strings:

```json
{
  "proxies": [
    {
      "url": "http://customer-user-cc-vn:pass1@proxy.example.com:7777",
      "country": "VN",
      "tags": ["vn-pool"]
    },
    {
      "url": "http://customer-user-cc-us:pass2@proxy.example.com:7777",
      "country": "US",
      "tags": ["us-pool"]
    },
    "socks5://res-user:res-pass@198.51.100.5:1080"
  ]
}
```

#### Response (HTTP 200):
```json
{
  "status": "ok",
  "added_count": 3,
  "added_ids": [
    "proxy.example.com:7777:customer-user-cc-vn",
    "proxy.example.com:7777:customer-user-cc-us",
    "198.51.100.5:1080:res-user"
  ],
  "errors": []
}
```

---

### 3.3 Supported Proxy URL Formats

| Format Syntax | Example | Protocol |
| :--- | :--- | :--- |
| **Bare IPv4 / IPv6 (Default `:8080`)** | `198.51.100.4`, `198.51.100.4#US`, `[2001:db8::1]` | HTTP (`:8080`) |
| **User/Pass + Bare IP (Default `:8080`)** | `user:pass@198.51.100.4`, `user:pass@2001:db8::1` | HTTP (`:8080`) |
| **Copy-Pasted `curl` Proxy Snippet** | `curl -x https://user:pass@na1.px.enzonic.com:21403 ...` | Auto-stripped (`HTTP` / `HTTPS` / `SOCKS5`, auto-region `NA`) |
| **Standard HTTP / HTTPS URL** | `http://user:pass@proxy.example.com:7777`, `https://u:p@host:443` | HTTP / HTTPS (TLS) |
| **SOCKS5 URL** | `socks5://user:pass@198.51.100.10:1080` | SOCKS5 (RFC 1928/1929) |
| **Group / Host Range Expression** | `https://u:p@jp-tok-v150-159.prod.surfshark.com:443` | Group Proxy (auto round-robin) |
| **Vendor Shorthand** | `proxy.example.com:7777:user:pass` | HTTP |
| **Dual-Stack IPv6** | `http://user:pass@[2001:db8::1]:8080` | Dual-Stack IPv6 |
| **Passwords with `=` or `%`** | `http://user:pass=token%21@proxy:8080` | Preserved without truncation |

---

### 3.4 Automatic Username Country Parsing & `-cc-<country>` Injection

Proxy Guard automatically parses the following patterns in the username string to deduce the proxy's country code:

| Pattern in Username | Example Username | Inferred Country |
| :--- | :--- | :---: |
| `-cc-<iso>` | `customer-resi_xyz-cc-vn` | `"VN"` |
| `_cc_<iso>` | `user_cc_us` | `"US"` |
| `-country-<iso>` | `client-country-de` | `"DE"` |
| `_country-<iso>` | `client_country-sg` | `"SG"` |
| `-zone-<iso>` | `bot-zone-jp` | `"JP"` |

**Clean Pool + `-cc-<country>` Injection (`POST /config` & `POST /proxies/add`)**:
You can keep every line in `upstream_proxy_pool` clean (`http://username:password@host:port`) without manually editing each username:
- Pass `"default_country": "-cc-vn"` (or `"default_country": "VN"` with `"append_cc_to_username": true`) in `POST /config`, or `"country": "-cc-vn"` in `POST /proxies/add`.
- Proxy Guard automatically injects `-cc-vn` into each proxy's username (`http://username-cc-vn:password@host:port`), updates its unique ID, and deduplicates duplicate entries.

---

## 4. Proxy Management & Module Configuration Endpoints

### 4.1 `GET /proxies/list`
Returns all registered upstream proxies with passwords masked.

#### Response (HTTP 200):
```json
{
  "status": "ok",
  "strategy": "cost_bandit",
  "total_proxies": 1,
  "proxies": [
    {
      "id": "proxy.example.com:7777:customer-resi_test01-cc-vn",
      "name": "proxy.example.com:7777",
      "protocol": "http",
      "host": "proxy.example.com",
      "port": 7777,
      "auth": {
        "username": "customer-resi_test01-cc-vn",
        "password": "***"
      },
      "country": "VN",
      "tags": ["residential"],
      "weight": 1,
      "enabled": true,
      "success_count": 150,
      "failure_count": 0,
      "url": "http://customer-resi_test01-cc-vn:***@proxy.example.com:7777"
    }
  ]
}
```

---

### 4.2 `POST /proxies/remove` (alias `POST /proxies/remove-batch`)
Removes one upstream proxy (`id`) or multiple selected upstream proxies in batch (`ids`) from the active pool.

#### Single Proxy Request Payload:
```json
{
  "id": "proxy.example.com:7777:customer-resi_test01-cc-vn"
}
```

#### Multi-Select Batch Delete Payload:
```json
{
  "ids": [
    "jp-tok-v150-159.prod.surfshark.com:443:u_jp",
    "us-nyc-v{050-059}.prod.surfshark.com:443:u_us"
  ]
}
```

#### Response (HTTP 200):
```json
{
  "status": "ok",
  "message": "Removed 2 proxy record(s)",
  "removed_count": 2,
  "removed_ids": [
    "jp-tok-v150-159.prod.surfshark.com:443:u_jp",
    "us-nyc-v{050-059}.prod.surfshark.com:443:u_us"
  ]
}
```

---

### 4.3 `POST /proxies/strategy`
Updates the global rotation strategy for the pool.

#### Request Payload:
```json
{
  "strategy": "cost_bandit"
}
```
*Valid values*: `"cost_bandit"`, `"p2c_peak_ewma"`, `"dynamic_clean"`, `"clean_strict"`, `"round_robin"`, `"sticky_session"` (`"sticky_10m"`), `"lowest_failures"`, `"random"`.

#### Response (HTTP 200):
```json
{
  "status": "ok",
  "message": "Strategy updated to CostBandit"
}
```

---

### 4.4 `POST /proxies/report`
Reports proxy health feedback (`success: true | false`) from clients so routing avoids blocked, rate-limited, or failing proxies, and records run/traffic telemetry into `mod_proxy_guard__metrics`:
- `success: true`: Increments `success_count`, resets `failure_count`, clears any 407 quarantine or 429/403 cooldown, and clears the caller's `(client_ip, provider)` block.
- `success: false` with `status_code: 407` or `auth_error: true`: Places proxy in **300s 407 quarantine** (`quarantined: true`).
- `success: false` with `status_code: 429 | 403` or `rate_limited: true`: Places proxy in **60s rate-limit/anti-bot cooldown** (`cooldown: true`, scoped to `(proxy, provider)` when `provider` is provided without `"global": true`).
- `success: false` from a `client_ip` (without 407/429/403 or `"global": true`): Isolates the block to **`(client_ip, provider)`** for 300s (`"client_scoped": true`, `"provider": "..."`) without poisoning global health (`Recovering` / `Failing`).

#### Request Payload:
```json
{
  "id": "proxy.example.com:7777:customer-resi_test02",
  "success": true,
  "provider": "muse",
  "status_code": 200,
  "blocked_requests": 24,
  "forwarded_requests": 8,
  "direct_bypassed_requests": 6,
  "bytes_saved": 12450000,
  "bytes_tx": 140000,
  "bytes_rx": 820000
}
```
*(All traffic fields `blocked_requests`, `forwarded_requests`, `direct_bypassed_requests`, `bytes_saved`, `upstream_bytes_used`, `bytes_tx`, `bytes_rx`, `cache_hits`, `cache_bytes_saved`, and `pool` are optional; omitting them still records 1 completed session request for the proxy's pool.)*

#### Response (HTTP 200):
```json
{
  "status": "ok",
  "id": "proxy.example.com:7777:customer-resi_test02",
  "success": true,
  "quarantined": false,
  "cooldown": false,
  "provider_scoped": false,
  "client_scoped": false,
  "provider": "muse",
  "metrics_recorded": true,
  "message": "Proxy health result recorded"
}
```

### 4.5 `GET /module-proxy` & Local `:3128` Routing Auth (HTTP + Inbound SOCKS5)

Returns 4-field module proxy connection info (`protocol`, `server_address`, `port`, `account`, `password`, `socks5_proxy`) plus Cloudflare awareness (`behind_cloudflare`, `cloudflare_note`), `local_url`, and `ssh_tunnel`. Supports query parameters `?protocol=http|socks5&pool=&country=&session_id=&provider=&round_robin=true&dynamic_clean=true&preferred_id=`.

Port `:3128` auto-detects both **HTTP/HTTPS CONNECT** and **inbound SOCKS5 (RFC 1928 + RFC 1929 username/password)** on the same listener. When a public password is configured (via Dashboard `🔒 Set Password`, `POST /config` `{"proxy_password": "..."}`, or `PROXY_GUARD_PROXY_PASSWORD`), API responses set `password_required: true` and return `"<PROXY_PASSWORD>"` without leaking secrets; invalid credentials fail closed (`HTTP 407` or SOCKS5 auth failure `0x01`).

#### `account` Routing Syntax (`http://<account>:<password>@<host>:3128` or `socks5h://<account>:<password>@<host>:3128`):

| Account Pattern | Example | Behavior |
| :--- | :--- | :--- |
| `auto` (or empty when auth disabled) | `http://auto:<pw>@host:3128` | Uses configured pool & rotation strategy across all healthy upstream proxies. |
| **`region-<REG>`** | `http://region-NA:<pw>@host:3128`, `http://region-EU:<pw>@host:3128` | Filters to regional gateways (`NA`, `EU`, `APAC`) without selecting a fixed country (`v1.67.0+`). |
| **`rr` / `round_robin` / `rr-<CC>` / `rr-<CC>-<provider>`** | `http://rr:<pw>@host:3128`, `socks5h://rr-US-muse:<pw>@host:3128` | Forces strict per-request Round-Robin rotation across healthy proxies instead of keeping a sticky/leased proxy, optionally filtered to `<CC>` and `<provider>`. |
| **`<pool>~<CC>~<session>[~<provider>]~rr`** | `http://~US~w1~rr:<pw>@host:3128`, `socks5h://residential~US~worker~domain~rr:<pw>@host:3128` | Forces strict Round-Robin rotation with optional pool, country, and provider scope (disables `:3128` lease affinity and sticky session pinning). |
| **`clean` / `clean-<CC>` / `clean-<CC>-<provider>`** | `http://clean:<pw>@host:3128`, `socks5h://clean-US-muse:<pw>@host:3128` | Activates `dynamic_clean` tiered load balancing (high-success-rate `static_ip` → `residential` RR), optionally filtered to `<CC>` and scoped to `<provider>`. |
| **`<pool>~<CC>~<session>[~<provider>]~clean`** | `http://~US~w1~domain~clean:<pw>@host:3128`, `socks5h://residential~US~worker~east~domain~clean:<pw>@host:3128` | Activates `dynamic_clean` with optional pool, country, session, and provider scope (preserves `~` inside `<session>` when trailing `~<provider>~clean` is used; keeps literal pool names like `clean` distinct when `~clean` is omitted). |
| **Bare 2-letter ISO code** (`CC`) | `http://us:<pw>@host:3128`, `http://jp:<pw>@host:3128` | Filters to proxies matching country `US` / `JP` (excluding `region_only` gateways) and applies the active rotation strategy. |
| `<pool>~<CC>~<session>[~<provider>]` | `http://surfshark~US~w1:<pw>@host:3128`, `http://static_ip~GB~w1~muse:<pw>@host:3128` | Selects named pool, ISO country, sticky session key, and optional provider scope together (any segment may be omitted, e.g. `~VN~s1` or `~~s1~domain`). |
| `id-<proxy_id>` | `http://id-proxy.example.com:8080:<pw>@host:3128` | Pins traffic directly to the specific upstream proxy ID (available in 1 click via **Use Module** in the dashboard). |
| `<session_id>` (length != 2) | `http://worker1:<pw>@host:3128` | Treats custom token as sticky `session_id`. |

*(For plain-HTTP requests or HTTP `CONNECT` handshakes sent directly to `:3128`, you can also pass `X-Proxy-Round-Robin: true`, `X-Proxy-Dynamic-Clean: true`, `X-Proxy-Strategy: round_robin|dynamic_clean|cost_bandit`, and `X-Proxy-Provider: <name>` proxy headers; in Playwright/Puppeteer, prefer `proxy.username` so custom headers are never leaked to target websites over HTTPS.)*

### 4.6 `GET` / `POST /config`

Reads or persists gateway configuration in `gateway.db` (`mod_proxy_guard__*` tables):
- **`GET /config`**: Returns `status`, `upstream_proxy_pool`, `upstream_proxy_url`, `default_country`, `append_cc_to_username`, `rotation_strategy`, `proxy_listener_port`, `proxy_password_configured` (boolean — never leaks secret), `client_ip_allowlist` (array of IPv4/IPv6/CIDR strings), `max_concurrent_per_proxy` (`0` = unlimited), category flags (`block_analytics`, `block_ads`, `block_telemetry`, `block_media`, `block_fonts`), `default_route`, `cache`, and `cost_per_gb_usd`.
- **`POST /config`**: Accepts any subset of those fields, optional 4-field `server_address`/`port`/`account`/`password`, `"proxy_password": "<secret>"` (or `null` / `""` to clear public auth), `"client_ip_allowlist": ["127.0.0.1", "10.0.0.0/8"]` (validated strictly; empty array allows all), and `"max_concurrent_per_proxy": 5` (`0` = unlimited, max `1024`). Env overrides: `PROXY_GUARD_CLIENT_IP_ALLOWLIST` and `PROXY_GUARD_MAX_CONCURRENT_PER_PROXY`.

---

## 5. Traffic Optimization & Audit Logs

### 5.1 `GET /logs` & Request Reduction %
Retrieves live entries from the bounded request audit log buffer (up to 100 entries; routine `LEASE` / `Report OK` / `Forwarded (Upstream)` logs are recorded for metered `RESI` pools while errors `407`/`502`/`404` are recorded across all pools as of `v1.69.0`).

#### Query Parameters:
- `limit` (integer, optional, default `50`): Maximum entries to return.

#### Response (HTTP 200):
```json
{
  "status": "ok",
  "request_reduction_percentage": 78.5,
  "total_requests": 200,
  "blocked_requests": 157,
  "forwarded_requests": 43,
  "bytes_saved": 142606336,
  "estimated_cost_saved_usd": 0.4648,
  "logs_count": 2,
  "logs": [
    {
      "id": "req_200",
      "timestamp": "2026-12-10T14:05:10Z",
      "method": "CONNECT",
      "url": "https://ciscobinary.openh264.org:443",
      "host": "ciscobinary.openh264.org",
      "action": "Block204",
      "category": "Telemetry",
      "reason": "Cisco OpenH264 codec download bloat",
      "bytes_saved": 535552,
      "client_ip": "198.51.100.42"
    },
    {
      "id": "req_199",
      "timestamp": "2026-12-10T14:05:09Z",
      "method": "GET",
      "url": "http://www.google-analytics.com/analytics.js",
      "host": "www.google-analytics.com",
      "action": "MockScript",
      "category": "Analytics",
      "reason": "Google Analytics tracker mocked with safe JS stub",
      "bytes_saved": 45000,
      "client_ip": "127.0.0.1"
    }
  ]
}
```

---

### 5.2 `POST /logs/clear`
Clears the request audit log buffer.

#### Response (HTTP 200):
```json
{
  "status": "ok",
  "message": "Request logs cleared"
}
```

---

### 5.3 `GET /metrics` & `POST /metrics/reset`
Returns cumulative counters for bandwidth, wire transfer (`bytes_tx` / `bytes_rx`), per-pool usage, HTTP cache hits, RESI-only optimization savings (`v1.69.0+`), and USD cost savings.

#### Response (HTTP 200):
```json
{
  "total_requests": 1520,
  "blocked_requests": 760,
  "forwarded_requests": 340,
  "direct_bypassed_requests": 420,
  "bytes_saved": 142606336,
  "upstream_bytes_used": 15728640,
  "bytes_tx": 180000,
  "bytes_rx": 4200000,
  "pool_stats": {
    "residential": {
      "requests": 120,
      "bytes_tx": 180000,
      "bytes_rx": 4200000
    }
  },
  "cache_hits": 85,
  "cache_misses": 40,
  "cache_bytes_saved": 8388608,
  "cost_per_gb_usd": 3.5,
  "estimated_cost_saved_usd": 0.4648,
  "gb_saved": 0.1328,
  "gb_upstream_used": 0.0146,
  "gb_total_original": 0.1475,
  "data_reduction_percentage": 90.1,
  "resi_only_optimization": true,
  "resi_bytes_saved": 142606336,
  "gb_resi_saved": 0.1328,
  "resi_upstream_bytes": 4380000,
  "gb_resi_upstream_used": 0.0041,
  "resi_data_reduction_percentage": 97.0,
  "resi_cost_saved_usd": 0.4648
}
```

---

### 5.4 `POST /evaluate`
Simulates whether a single URL will be blocked, mocked, direct-bypassed, pool-routed, or forwarded before executing a real request.

#### Request Payload:
```json
{
  "url": "https://www.google-analytics.com/analytics.js",
  "method": "GET",
  "resource_type": "script"
}
```

#### Response (HTTP 200):
```json
{
  "url": "https://www.google-analytics.com/analytics.js",
  "method": "GET",
  "resource_type": "script",
  "action": "mock_script",
  "matched_rule_id": "ga-analytics",
  "category": "analytics",
  "estimated_bytes_saved": 85000,
  "mock": {
    "status": 200,
    "content_type": "application/javascript; charset=utf-8",
    "body": "window.ga=window.ga||function(){};window.gtag=window.gtag||function(){};window.dataLayer=window.dataLayer||[];"
  },
  "reason": "Google Analytics script mocked with harmless stub"
}
```

---

### 5.5 `POST /optimize-flow`
Analyzes a batch of HTTP request objects (`url`, optional `method`, optional `resource_type`, optional `size_bytes`) to compute estimated MB reduction, USD cost savings, and per-request decisions.

#### Request Payload:
```json
{
  "requests": [
    { "url": "https://ciscobinary.openh264.org/openh264.zip", "size_bytes": 524288 },
    { "url": "https://googletagmanager.com/gtm.js?id=GTM-XYZ", "size_bytes": 122880 },
    { "url": "https://quotes.toscrape.com/page/1", "size_bytes": 14336 }
  ]
}
```

#### Response (HTTP 200):
```json
{
  "total_flow_requests": 3,
  "blocked_requests": 2,
  "forwarded_requests": 1,
  "original_estimated_mb": 0.6309,
  "optimized_estimated_mb": 0.0137,
  "reduction_percentage": 97.8,
  "cost_saved_usd": 0.0021,
  "decisions": [
    {
      "url": "https://ciscobinary.openh264.org/openh264.zip",
      "method": "GET",
      "resource_type": "other",
      "action": "block204",
      "matched_rule_id": "browser-openh264",
      "category": "telemetry",
      "estimated_bytes_saved": 524288,
      "mock": null,
      "reason": "Cisco OpenH264 codec download bloat"
    }
  ]
}
```
*(Note: The MCP tool `optimize_flow` / `proxy-guard__optimize_flow` additionally accepts raw HAR 1.2 entries with nested `request.url` and `response.bodySize` / `response.content.size`.)*

---

## 6. MCP (Model Context Protocol) Tool Reference

Proxy Guard exposes all **17 MCP tools** unprefixed on its isolated MCP endpoint (`POST /mcp/proxy-guard`, `GET /mcp/proxy-guard/sse`, `POST /mcp/proxy-guard/t/<token>`, `POST /custom/proxy-guard/mcp`, or `toolcase-gateway --mcp --module proxy-guard`, authenticated via `GW_MCP_KEY_PROXY_GUARD`), and prefixed as `proxy-guard__<tool>` on the global gateway endpoint (`POST /mcp`).

| MCP Tool Name (`/mcp/proxy-guard` unprefixed \| `/mcp` prefixed) | Arguments Schema | Expected Output |
| :--- | :--- | :--- |
| `get_next_proxy` (`proxy-guard__get_next_proxy`) | `{"country": "VN", "strategy": "cost_bandit", "session_id": "profile-1", "provider": "meta"}` | Leased proxy credentials, `module_proxy`, and Playwright launch config. |
| `add_upstream_proxy` (`proxy-guard__add_upstream_proxy`) | `{"url": "...", "name": "...", "country": "US", "tags": ["res"]}` | Registration confirmation with proxy ID and auto-detected region metadata. |
| `list_upstream_proxies` (`proxy-guard__list_upstream_proxies`) | `{}` | JSON array of active proxies with masked secrets. |
| `remove_upstream_proxy` (`proxy-guard__remove_upstream_proxy`) | `{"id": "proxy.example.com:7777"}` or `{"ids": ["id1", "id2"]}` | Confirmation message with removed count & IDs. |
| `update_upstream_proxy` (`proxy-guard__update_upstream_proxy`) | `{"id": "...", "name": "...", "country": "US", "pool_name": "vip", "enabled": true}` | Updated masked proxy record (preserves password/counters unless specified). |
| `batch_update_proxies` (`proxy-guard__batch_update_proxies`) | `{"ids": ["id1", "id2"], "pool_name": "static_ip", "reset_health": true}` | Bulk-updated proxy count and IDs. |
| `range_check_proxies` (`proxy-guard__range_check_proxies`) | `{"server_address": "jp-tok-v150-159.prod.surfshark.com:443", "add_healthy": true, "round_robin": true}` | Expanded range probe results (`exit_ip` / `resolved_ip`, `latency_ms`) and registered IDs. |
| `set_rotation_strategy` (`proxy-guard__set_rotation_strategy`) | `{"strategy": "cost_bandit"}` | Updated strategy acknowledgment. |
| `test_proxy` (`proxy-guard__test_proxy`) | `{"id": "...", "target_url": "http://api.ipify.org?format=json"}` | Live probe status, HTTP status code, latency (`ms`), and resolved exit IP. |
| `get_request_logs` (`proxy-guard__get_request_logs`) | `{"limit": 25}` | Ring-buffer logs and request reduction percentage. |
| `get_metrics` (`proxy-guard__get_metrics`) | `{}` | Cumulative metrics counters, RESI-only optimization breakdown, and dollar savings. |
| `evaluate_url` (`proxy-guard__evaluate_url`) | `{"url": "...", "method": "GET", "resource_type": "script"}` | Diagnostic `FilterDecision` (`block204`, `mock_script`, `bypass_direct`, `route_pool`, `forward_upstream`). |
| `optimize_flow` (`proxy-guard__optimize_flow`) | `{"requests": [{"url": "...", "size_bytes": 524288}]}` | Batch flow or HAR 1.2 bandwidth & dollar savings summary. |
| `generate_script` (`proxy-guard__generate_script`) | `{"target": "playwright_ts"}` | Ready-to-run client automation script (`playwright_ts`, `playwright_py`, `puppeteer_ts`, `mitmproxy_py`). |
| `configure_rules` (`proxy-guard__configure_rules`) | `{"add_pool_routes": [{"domain": "services.domain.example", "pool": "residential"}], "add_direct_bypass_domains": ["cdn.jsdelivr.net"], "default_route": "direct", "cache": {"enabled": true}}` | Updates category toggles, custom block/whitelist/direct-bypass rules, named pool split-routing, fallback route, and bounded HTTP response cache. |
| `chat` (`proxy-guard__chat`) | `{"prompt": "https://www.google-analytics.com/analytics.js"}` | OpenAI-compatible chat response for status and URL evaluation queries. |
| `list_models` (`proxy-guard__list_models`) | `{}` | Lists OpenAI-compatible models exposed by Proxy Guard. |

---

## 7. Error Codes & Troubleshooting Guide

| HTTP Status | Error Body / Cause | Solution |
| :---: | :--- | :--- |
| **407** | `HTTP 407 Proxy Authentication Required` (on local `:3128`) | Public module proxy password protection (`proxy_password` / `PROXY_GUARD_PROXY_PASSWORD`) is active. Provide the configured password in `http://<account>:<password>@host:3128` (e.g. `auto:<pw>` or `us:<pw>`). |
| **404** | `{"error": "No healthy upstream proxy available in pool"}` (or `... for country '<CC>' in pool`) | Pool is empty, all proxies are in quarantine/cooldown, or no proxy matches/adapts to the requested country/pool (note `region_only: true` gateways are intentionally excluded when `country` is set). Add proxies via UI (`/custom/proxy-guard/ui`), Settings (`/modules/proxy-guard/config`), or `POST /proxies/add`. |
| **400** | `{"error": "Invalid proxy definition: ..."}` / `{"error": "No valid proxy resolved from payload"}` | The payload sent to `/proxies/add` did not include a valid `"url"`, 4-field `server_address` + `port`, or `proxies` array. |
| **400** | `{"error": "Missing required 'id' field"}` | The payload sent to `/proxies/remove`, `/proxies/update`, or `/proxies/report` omitted `"id"` (or `"ids"` on `/proxies/remove`). |
| **502** | `HTTP/1.1 502 Bad Gateway` when calling REST paths on `:3128` | Port `:3128` is strictly the forward HTTP/CONNECT & SOCKS5 proxy listener. Send REST API requests to Toolcase Gateway on port `:28130` (`http://127.0.0.1:28130/custom/proxy-guard/...`). |
