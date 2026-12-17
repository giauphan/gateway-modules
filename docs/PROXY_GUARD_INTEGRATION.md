# Proxy Guard & Multi-Proxy Gateway Integration Guide (`v1.69.0`)

> **Native Rust proxy interceptor, multi-upstream rotation pool, and 60%+ to 95% bandwidth cost reducer for Toolcase Gateway.**  
> Optimized for automated scrapers, headless browsers (Playwright, Puppeteer), and AI agents.

---

## 1. System Architecture & Flow Topology

When running browser automation or scraping tools through paid residential/mobile proxies ($3 – $15 / GB), browsers waste up to 90% of their bandwidth on background updater binaries, video codecs, analytics, and font files.

Proxy Guard sits between your automation tools and the paid proxy providers as a local intercepting gateway:

```text
┌─────────────────────────────────────────────────────────────┐
│                      AUTOMATION TOOLS                       │
│  Playwright (TS/Py) │ Puppeteer │ cURL │ Python Requests    │
└──────────────────────────────┬──────────────────────────────┘
                               │ HTTP / HTTPS CONNECT / SOCKS5 (:3128)
                               ▼
┌─────────────────────────────────────────────────────────────┐
│             TOOLCASE GATEWAY / PROXY GUARD                  │
│     Proxy Listener (:3128)  │  REST & UI (:28130)           │
│                                                             │
│  1. Request Classifier & 3-Way Domain Split Router          │
│     ├── REJECT / Mock (0 Bytes sent upstream):              │
│     │   ├── Browser Bloat (*.gvt1.com Widevine: ~9.1MB)     │
│     │   ├── OpenH264 Video Codec (~523KB)                   │
│     │   ├── Google Tag Manager / GA4 (Mock JS Stub)         │
│     │   ├── Meta Pixel, Sentry, New Relic (Mock JS Stub)    │
│     │   └── Custom Web Fonts (.woff2, .ttf) & scontent      │
│     ├── DIRECT Bypass (BypassDirect — 0 GB paid proxy):     │
│     │   ├── Public static CDNs (static.xx.fbcdn.net,        │
│     │   │   js.stripe.com, custom add_direct_bypass_domains)│
│     │   └── Preserves original TLS fingerprint & HTTP cache │
│     └── Forward Upstream (Sensitive Domains Only):          │
│         ├── services.domain.example, app.example, auth.meta.com    │
│         ├── Request Optimizer (strip utm_*, fbclid, sec-ch) │
│         └── RFC 9110 Safe Compression Rewriter              │
│                                                             │
│  2. Multi-Upstream Proxy Pool & Health Manager              │
│     ├── Dynamic Clean (Static IP -> High-Success Resi RR)   │
│     ├── Round-Robin / Random / Lowest-Failures / Sticky 10m │
│     └── SOCKS5 & HTTP/HTTPS Upstream Tunneling              │
└──────────────────────────────┬──────────────────────────────┘
                               │ Forwarding allowed traffic only
                               ▼
┌─────────────────────────────────────────────────────────────┐
│               PAID UPSTREAM PROXY POOL                      │
│  Surfshark │ Oxylabs │ Bifrost │ DataImpulse │ SOCKS5/IPv6  │
└──────────────────────────────┬──────────────────────────────┘
                               │ Clean Static / Residential IP
                               ▼
┌─────────────────────────────────────────────────────────────┐
│                     TARGET WEBSITES                         │
│             Domain Example │ E-Commerce │ SaaS APIs         │
└─────────────────────────────────────────────────────────────┘
```

### 1.1 Persistent Storage in Toolcase Gateway (`gateway.db`, v1.22.0+)

When running inside Toolcase Gateway (or alongside `.gw_state/gateway.db`), `proxy-guard` automatically resolves the gateway SQLite database (`PROXY_GUARD_DB_PATH` → `GW_MODULE_DB_PATH` → `GW_STATE_DIR/gateway.db` → `.gw_state/gateway.db`) and persists all live state across invocations, restarts, and upgrades:

- Registered tables in `module_tables`: `mod_proxy_guard__metrics`, `mod_proxy_guard__request_logs`, `mod_proxy_guard__proxies`, `mod_proxy_guard__rules`, and `mod_proxy_guard__settings`.
- Any existing `.state/*.json` files are automatically migrated on first boot when tables are empty.
- Standalone invocations without a gateway database fall back transparently to `.state/*.json`.

---

## 2. Multi-Proxy Pool Configuration

Proxy Guard supports managing multiple upstream proxies with automatic rotation, health monitoring, and failover.

### 2.1 Supported Proxy Formats

| Format | Example | Protocol |
| :--- | :--- | :--- |
| **Standard URL with Auth** | `http://user:pass@proxy.example.com:7777` | HTTP / HTTPS |
| **SOCKS5 URL with Auth** | `socks5://user:pass@198.51.100.10:1080` | SOCKS5 (RFC 1928/1929) |
| **Group / Host Range Expression** | `https://user:pass@jp-tok-v150-159.prod.surfshark.com:443` | Group Proxy (`Group · 10 IPs`) |
| **Compact Vendor Format** | `198.51.100.50:9000:myuser:mypass` | HTTP |
| **Bracketed IPv6** | `http://user:pass@[2001:db8::1]:8080` | Dual-Stack IPv6 |
| **URL-Encoded Passwords** | `http://user:pass%2Bword%2F123@proxy.io:8080` | Preserves `+`, `/`, `@` |

### 2.2 Adding Proxies via Toolcase Gateway HTTP API

*(Note: Send REST API requests to Toolcase Gateway on `:28130`; `:3128` is the forward proxy listener.)*

```bash
# Add an Oxylabs residential proxy tagged for US traffic
curl -X POST http://127.0.0.1:28130/custom/proxy-guard/proxies/add \
  -H "Content-Type: application/json" \
  -d '{
    "url": "http://customer-xyz:pass123@proxy.example.com:7777",
    "name": "oxylabs-us-1",
    "country": "US",
    "tags": ["residential", "fast"]
  }'

# Add a backup SOCKS5 proxy
curl -X POST http://127.0.0.1:28130/custom/proxy-guard/proxies/add \
  -H "Content-Type: application/json" \
  -d '{
    "url": "socks5://res-user:res-pass@198.51.100.20:1080",
    "name": "backup-socks5",
    "country": "DE",
    "tags": ["backup", "socks5"]
  }'
```

### 2.3 Rotation Strategies (Global & Per-Request)

#### Global Strategy Configuration
You can configure the pool's default rotation strategy on the fly:

```bash
curl -X POST http://127.0.0.1:28130/custom/proxy-guard/proxies/strategy \
  -H "Content-Type: application/json" \
  -d '{"strategy": "dynamic_clean"}'
```

Available strategies:
- `round_robin` (Default): Distributes requests equally across all enabled, healthy proxies.
- `dynamic_clean`: Cleanliness-first tiered load balancer — prioritizes clean high-success-rate `static_ip` proxies first, then overflows to high-success-rate `residential` proxies via strict round-robin.
- `sticky_session` (`sticky_10m`): Pins traffic (per `session_id` or pool/country slot) to 1 proxy IP for a 10-minute (600s) window, then rotates automatically or fails over immediately on consecutive errors / HTTP 407.
- `lowest_failures`: Prioritizes proxies with the lowest error counts and highest success counts.
- `random`: Random selection from healthy proxies in the pool.

#### Per-Request Strategy & Country Selection
Instead of changing the global strategy for all workers, individual requests or browser contexts can override the rotation strategy and filter by country on the fly:

> 📘 **Full API Reference**: For exhaustive field schemas, JSON response payloads, and error codes, see [**API Payload Reference Guide**](./PROXY_GUARD_API_PAYLOAD_REFERENCE.md).

1. **Via `:3128` Proxy Username Routing (`Proxy-Authorization` / SOCKS5 Auth — Recommended for Browsers & HTTPS)**:
   Pass `<pool>~<CC>~<session>[~<provider>][~clean]`, `clean-<CC>`, or a 2-letter ISO code (`us`, `vn`) as the proxy username on `http://127.0.0.1:3128` or `socks5h://127.0.0.1:3128` (with `PROXY_GUARD_PROXY_PASSWORD` or `x` as password). Proxy Guard applies the routing at `HTTP CONNECT` / SOCKS5 handshake time without leaking custom headers to target HTTPS servers.

2. **Via REST API (`/proxies/next`)**:
   Query parameters or request body take immediate precedence:
   ```bash
   # POST JSON Body (Recommended)
   curl -s -X POST http://127.0.0.1:28130/custom/proxy-guard/proxies/next \
     -H "Content-Type: application/json" \
     -d '{
       "country": "VN",
       "strategy": "dynamic_clean",
       "session_id": "profile-99"
     }'

   # Query parameter (GET)
   curl -s "http://127.0.0.1:28130/custom/proxy-guard/proxies/next?country=VN&strategy=lowest_failures"
   ```

   **Payload Fields for `POST /proxies/next`**:
   | Field | Type | Description |
   | :--- | :--- | :--- |
   | `country` | `string` (Optional) | Two-letter ISO country code (`"VN"`, `"US"`, etc.). Case-insensitive; fails closed (`404`) if no proxy matches/adapts. |
   | `strategy` | `string` (Optional) | Balancing mode: `"round_robin"`, `"dynamic_clean"`, `"sticky_session"`, `"lowest_failures"`, `"random"`. |
   | `dynamic_clean` | `boolean` (Optional) | Shortcut to enable `"dynamic_clean"` tiered load balancing for this lease. |
   | `session_id` | `string` (Optional) | Sticky session key. Binds consecutive requests to the same proxy IP. |
   | `pool` | `string` (Optional) | Named pool filter (`"residential"`, `"static_ip"`). Fail-closed (`404`) on mismatch. |
   | `provider` | `string` (Optional) | Target service scope (e.g. `"meta"`, `"muse"`) for per-`(client_ip, provider)` failure isolation. |
   | `tag` | `string` (Optional) | Tag filter (e.g. `"residential"`, `"mobile"`). |
   | `preferred_id` | `string` (Optional) | Preferred proxy ID (`host:port` or `host:port:username`) if healthy. |
   | `exclude_ids` | `string[]` (Optional) | Failed proxy IDs to skip on retry. |

3. **Via MCP Tool**:
   Call `get_next_proxy` on `/mcp/proxy-guard` (or `proxy-guard__get_next_proxy` on `/mcp`) with arguments:
   ```json
   {
     "country": "VN",
     "strategy": "dynamic_clean",
     "session_id": "profile-99"
   }
   ```

---

### 2.4 Managing Proxies in the UI

You can manage and save multi-proxies in two places within the user interface:

#### Method A: Toolcase Gateway Settings UI (Configuration Page)
- **Path**: Navigate to **Modules** > **proxy-guard** > **Configuration** (or open `http://127.0.0.1:28130/modules/proxy-guard/config`).
- **Field**: In the **"Upstream Multi-Proxy Pool (1 per line)"** textarea, paste clean unique proxies (`http://username:password@host:port` or `socks5://username:password@host:port`, one per line — duplicates are automatically deduplicated).
- **Country Acronym & `-cc-<country>`**: Set **"Country Acronym (2-Letter ISO or -cc-XX)"** (`default_country`, e.g. `VN` or `-cc-vn`). Enable **"Append `-cc-<country>` to Username"** (or enter `-cc-vn` directly) to automatically inject `-cc-<country>` into each proxy's username without modifying every line.
- **Rotation Strategy**: Set the default strategy in the **"Proxy Rotation Strategy"** input (`round_robin`, `dynamic_clean`, `sticky_session`, `lowest_failures`, `random`, `cost_bandit`, `p2c_peak_ewma`).
- **Save**: Click **Save Settings**. Proxy Guard persists the pool to `gateway.db` (`mod_proxy_guard__proxies`) or `.state/proxies.json` and instantly reloads the pool into memory.

#### Method B: Interactive Proxy Guard Dashboard
- **Path**: Open `http://127.0.0.1:28130/custom/proxy-guard/ui` in your browser.
- **Features**:
  - Live metrics: Total active proxies, current rotation strategy, Request Reduction %, **RESI Used vs. RESI Saved** (`#resi-efficiency`), **Data Optimized (GB Saved)**, **Upstream Used (GB)**, and estimated cost savings in USD.
  - Proxy health table: Collapsible country groups, protocol, masked auth, host:port, country, tags, success/failure counts, and real-time status badges (`Healthy`, `Cooldown`, `Quarantined 407`, `Failing`).
  - **➕ Add Upstream Proxies / Group Range Check**: Register single 4-field proxies, multi-line batches, or host ranges (`jp-tok-v150-159.prod.surfshark.com:443`) stored as compact Group Proxy rows.
  - Per-row **Edit**, **Use Module**, **Restore**, and multi-select bulk **Remove**.

---

### 2.5 Empty Pool Handling & Client Fallback (`No healthy upstream proxy available in pool`)

When a fresh gateway instance is deployed, or before upstream proxies have been added, the proxy table (`mod_proxy_guard__proxies` / `.state/proxies.json`) contains 0 proxies. Calling `GET /custom/proxy-guard/proxies/next` or `POST /custom/proxy-guard/proxies/next` returns HTTP 404:

```json
{
  "error": "No healthy upstream proxy available in pool"
}
```

#### Causes
1. **Empty Pool**: No upstream proxies have been registered via the UI dashboard, Settings config, or API yet.
2. **All Proxies Quarantined / Cooldown / Failing**: Proxies were added, but all eligible candidates are currently in 407 quarantine, 429/403 cooldown, or unhealthy.
3. **Strict Country / Pool Mismatch**: Requesting a specific `country` (e.g. `?country=VN`) or `pool` when no healthy proxies in the pool match or can dynamically adapt to that country/pool.

#### Recommended Solutions & Best Practices
1. **Populate Upstream Proxies**:
   - Add your paid proxy credentials (e.g. Surfshark, Oxylabs, Bifrost, DataImpulse, or custom SOCKS5 nodes) using the UI at `http://127.0.0.1:28130/custom/proxy-guard/ui` or `/modules/proxy-guard/config`.
   - Alternatively, register proxies dynamically via API:
     ```bash
     curl -X POST http://127.0.0.1:28130/custom/proxy-guard/proxies/add \
       -H "Content-Type: application/json" \
       -d '{"url":"http://user:pass@proxy.example.com:7777","country":"US"}'
     ```
2. **Client-Side Graceful Fallback**:
   Automation scripts (such as Playwright, Puppeteer, or crawler bots) should catch the 404 error and fall back to local proxy settings (e.g., in `config/settings.yaml` or environment variables) so runs never abort unexpectedly:
   ```python
   # Python Requests / Playwright Client Example
   try:
       resp = requests.post(
           "http://127.0.0.1:28130/custom/proxy-guard/proxies/next",
           json={"country": "VN", "strategy": "dynamic_clean"},
           timeout=5,
       )
       if resp.status_code == 200:
           proxy_info = resp.json().get("playwright_config")
       else:
           # Fallback to local settings when pool is empty
           proxy_info = local_fallback_proxy()
   except Exception:
       proxy_info = local_fallback_proxy()
   ```
3. **Robust Route Matching (Query String & POST Body)**:
   Proxy Guard normalizes request paths by stripping URL query strings (`/proxies/next?country=VN` → `/proxies/next`) before matching routes. Clients may query the next proxy using either `GET /proxies/next?country=US&strategy=lowest_failures` or `POST /proxies/next` with a JSON payload `{"country":"US","strategy":"lowest_failures"}`.

---

### 2.6 Skipping Failed IPs & Client-Side Failover

When a client encounters a blocked, rate-limited, or unreachable IP, choose the failover pattern that matches how your client connects:
- **Use Option A (Lease API)** when your runner/browser fetches raw upstream credentials via `/proxies/next` and manages retries in application code.
- **Use Option B (`:3128` Proxy Listener)** when your HTTP/HTTPS/SOCKS5 client points directly at `proxy-guard` (`:3128`) and relies on automatic tunnel failover.

#### Option A: Lease API Retry Loop (`exclude_ids` + `POST /proxies/report`)
1. Pass `exclude_ids` to `POST /proxies/next` (or `?exclude_ids=id1,id2` on `GET /proxies/next`) to immediately skip failed proxy IDs on the retry request.
2. Call `POST /proxies/report` with `success: false` so subsequent requests also skip that IP:
   - Include `status_code: 407` for **300s auth quarantine**.
   - Include `status_code: 429` or `403` (or `rate_limited: true`) for **60s cooldown** (scoped to `(proxy, provider)` when `provider` is set and `global` is not `true`).
   - Include `client_ip` (optional if the gateway already receives `X-Forwarded-For` / `CF-Connecting-IP`, with optional `provider`) for **300s per-`(client_ip, provider)` isolation** without poisoning the IP for other clients or providers.

```python
import requests

BASE = "http://127.0.0.1:28130/custom/proxy-guard"
CLIENT_IP = "203.0.113.10"
exclude_ids = []

for attempt in range(3):
    lease = requests.post(
        f"{BASE}/proxies/next",
        json={
            "country": "US",
            "provider": "meta",
            "client_ip": CLIENT_IP,
            "dynamic_clean": True,
            "exclude_ids": exclude_ids,
        },
        timeout=5,
    )
    if lease.status_code != 200:
        break

    proxy_data = lease.json()
    proxy_id = proxy_data["proxy"]["id"]
    proxy_cfg = proxy_data["playwright_config"]

    try:
        # Run your request / browser flow using proxy_cfg...
        status = run_target_flow(proxy_cfg)
        if status in (200, 201):
            requests.post(
                f"{BASE}/proxies/report",
                json={
                    "id": proxy_id,
                    "success": True,
                    "provider": "meta",
                    "client_ip": CLIENT_IP,
                },
                timeout=5,
            )
            break

        # Target rejected or rate-limited this IP: report & skip on next iteration
        requests.post(
            f"{BASE}/proxies/report",
            json={
                "id": proxy_id,
                "success": False,
                "status_code": status,
                "provider": "meta",
                "client_ip": CLIENT_IP,
            },
            timeout=5,
        )
        exclude_ids.append(proxy_id)
    except Exception as exc:
        requests.post(
            f"{BASE}/proxies/report",
            json={
                "id": proxy_id,
                "success": False,
                "provider": "meta",
                "client_ip": CLIENT_IP,
                "error": str(exc),
            },
            timeout=5,
        )
        exclude_ids.append(proxy_id)
```

#### Option B: Direct `:3128` Proxy Listener Failover
When routing traffic directly through `http://<host>:3128` or `socks5h://<host>:3128`:
- **Automatic Tunnel Failover**: Proxy Guard automatically retries up to **5** upstream proxies if dialing, TLS handshake, or `407` proxy authentication fails, and puts `429`/`403` upstream responses into 60s cooldown.
- **Avoid Pinning**: Do not use `id-<proxy_id>` or `X-Proxy-Id` if you want automatic failover; use `auto`, `<CC>`, or `dynamic_clean` (`clean`, `clean-<CC>`, `~<CC>~<session>~<provider>~clean`).
- **Rotate `session_id` on Target Blocks**: If a target website blocks or challenges a request *inside* an established HTTPS tunnel, rotate your `session_id` (e.g., `~US~worker1-retry2~meta~clean`) and/or report the proxy via `POST /proxies/report` so the next request gets a fresh exit IP.

---

## 3. Bandwidth Optimization & Website Compatibility

Unlike crude blockers that return `403 Forbidden` on plain HTTP scripts or drop sockets unexpectedly (causing client-side JavaScript to crash with `Uncaught TypeError: window.dataLayer is undefined`), Proxy Guard uses early `CONNECT` rejection for bloat domains and **Synthetic Mock Generation** for plain-HTTP scripts:

### 3.1 Decision Breakdown

| Traffic Category | Domains / Patterns | Proxy Guard Action | Bandwidth Saved | Compatibility Impact |
| :--- | :--- | :--- | :---: | :--- |
| **Browser Background Bloat** | `*.gvt1.com`, `ciscobinary.openh264.org`, `update.googleapis.com` | **Block (204 / 403 CONNECT)** | **9.67 MB** | **0% impact**: Internal to browser, websites never call these. |
| **Analytics & Tag Managers** | `googletagmanager.com`, `google-analytics.com` | **Mock JS Stub / Early Block** | **0.20 MB** | **0% impact**: Provides `dataLayer`, `gtag()`, `ga()` stubs on plain HTTP; blocks upstream waste. |
| **Pixels & Error Telemetry** | `connect.facebook.net`, `js-agent.newrelic.com`, `sentry.io` | **Mock JS Stub / Empty JSON** | **0.07 MB** | **0% impact**: Provides `fbq()`, `Sentry.captureException()` stubs. |
| **Web Fonts** | `fonts.gstatic.com`, `fonts.googleapis.com` | **Block (204 / 403 CONNECT)** | **0.11 MB** | **0% impact**: Browser falls back to system fonts (Arial, Roboto); buttons and DOM selectors are identical. |
| **Anti-Fraud Profiling** | `online-metrix.net` (LexisNexis ThreatMetrix) | **Forwarded (Allowed)** | 0 KB | **Preserved**: Required by sensitive identity platforms (e.g. Domain Example) to prevent fraud rejection. |
| **Cloudflare Turnstile** | `challenges.cloudflare.com` | **Forwarded (Allowed)** | 0 KB | **Preserved**: Allows bot / automation tools to render and solve Turnstile Captchas cleanly. |

### 3.2 Live Request Audit Logs & Reduction Monitoring

Proxy Guard maintains a bounded request log buffer (latest 100 entries) capturing real-time network interception and lease events. This enables live debugging, audit compliance, and immediate verification that bloat traffic is stopped before hitting upstream proxies.

#### Real-Time Metric & Request Reduction Calculation
The system calculates request reduction percentage dynamically:
$$\text{Request Reduction \%} = \frac{\text{Blocked Requests}}{\text{Total Requests}} \times 100$$

#### REST Endpoints for Logs
- **Retrieve Request Logs (`GET /custom/proxy-guard/logs`)**:
  ```bash
  curl -s "http://127.0.0.1:28130/custom/proxy-guard/logs?limit=50"
  ```
  **Response Payload**:
  ```json
  {
    "status": "ok",
    "request_reduction_percentage": 78.5,
    "total_requests": 200,
    "blocked_requests": 157,
    "forwarded_requests": 43,
    "bytes_saved": 142606336,
    "estimated_cost_saved_usd": 0.4648,
    "logs_count": 3,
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
        "client_ip": "127.0.0.1"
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
      },
      {
        "id": "req_198",
        "timestamp": "2026-12-10T14:05:08Z",
        "method": "CONNECT",
        "url": "https://api.targetservice.com:443",
        "host": "api.targetservice.com",
        "action": "ForwardUpstream",
        "category": "Custom",
        "reason": "Allowed core application traffic",
        "bytes_saved": 0,
        "client_ip": "127.0.0.1",
        "upstream_proxy": "proxy.example.com:7777:customer-xyz"
      }
    ]
  }
  ```

- **Clear Audit Logs (`POST /custom/proxy-guard/logs/clear`)**:
  ```bash
  curl -s -X POST http://127.0.0.1:28130/custom/proxy-guard/logs/clear
  ```
  **Response**:
  ```json
  {
    "status": "ok",
    "message": "Request logs cleared"
  }
  ```

#### Live UI Dashboard (`/custom/proxy-guard/ui`)
The interactive web dashboard displays:
1. **Request Reduction % Card**: Real-time percentage badge showing how much traffic was filtered out before reaching paid proxies.
2. **Bandwidth & Upstream Usage Cards**: Instant readout of total GB saved vs. upstream data used, alongside USD cost savings.
3. **Live Intercepted Request Logs Table**:
   - Status badges with distinct color-coding for blocked, mocked, direct-bypassed, and upstream-forwarded events.
   - Domain, URL, category badge, timestamp, client IP, and bytes saved per entry.
   - **One-click "Clear Logs" button** with automatic host/path resolution for reverse proxy environments.

### 3.3 Domain Split Routing, Caching & TLS Fingerprint Strategy (v1.15.0+)

For strict anti-bot platforms such as **`services.domain.example`** and **`app.example`**, the most effective way to cut paid residential proxy GB consumption is **not just caching**, but **domain-based split routing** so heavy non-sensitive assets never traverse pay-per-GB proxies while sensitive hosts retain their exact original browser TLS fingerprint.

#### Built-In Split Routing, Sticky Sessions & Safe HTTP Cache
- **3-Way Split Routing (`Reject` / `Direct` / `Pool(name)`)**:
  - `Reject`: dropped early at `HTTP CONNECT` with `403 Forbidden` (**0 upstream connections, 0 upstream bytes**).
  - `Direct`: dials target directly with mandatory SSRF protection (blocks loopback, RFC1918, ULA, and `169.254.169.254`).
  - `Pool(name)`: fail-closed routing to a named upstream pool (e.g. `services.domain.example` & `*.domain.example` → `Pool("residential")`; `app.example` & `*.app.example` → `Pool("static_isp_us")`).
  - Deterministic precedence: **explicit user rules (exact > wildcard/suffix) → built-in catalog (`Reject`) → configurable `default_route` (`direct` / `forward_upstream` / `pool`)**.
- **Sticky Sessions for Rotating Residential Proxies**:
  - Configure `sticky_session: { enabled: true, ttl_secs: 600, username_template: "{base_user}_cr.{country}_sid.{session_id}_ttl.{ttl_mins}m" }` per upstream proxy (compatible with DataImpulse, Oxylabs, Bifrost, Evomi, IPRoyal).
  - Session key resolution priority: `Proxy-Authorization` (`<pool>~<CC>~<session>` or `<pool>:<session_id>` or `session-<id>`) → `X-Proxy-Session` header → auto-generated TTL-pinned internal session ID.
- **Safe Bounded HTTP Response Cache (Opt-In, No MITM)**:
  - Bounded LRU cache for repeatable plain-HTTP `GET`/`HEAD` API reads with `ETag`/`If-None-Match` revalidation and per-domain TTL overrides.
  - Mandatory bypass for write methods (`POST`/`PUT`/`PATCH`/`DELETE`), `Cookie`/`Authorization` headers, `Cache-Control: no-store`/`private`, and sensitive paths (`login`, `auth`, `token`, `oauth`, `verify`, `submit`).
  - Real-time metering in `GET /metrics`: `bytes_tx`, `bytes_rx`, `pool_stats`, `cache_hits`, `cache_misses`, and `cache_bytes_saved` (auto-flushed every 16 updates or 5 seconds, plus on graceful exit).

> [!IMPORTANT]
> **Critical IP-Alignment Rule When Using `default_route: "direct"`:**
> Never route only the bare apex domain when `default_route` is `"direct"`:
> - **Domain Example + CAPTCHA**: Route `services.domain.example`, `*.domain.example` (`my.domain.example`, `verify.domain.example`), **and** CAPTCHA domains (`challenges.cloudflare.com`, `*.hcaptcha.com`, `*.recaptcha.net`) through the **same `residential` pool + `session_id`**. If CAPTCHA falls back to `direct` (local IP) while Domain Example uses a US residential IP, verification tokens will be rejected for IP mismatch.
> - **App Example + Meta Login**: Route `app.example`, `*.app.example`, **`auth.meta.com`, `*.meta.com`**, and Stripe telemetry (`m.stripe.com`, `m.stripe.network`, `api.stripe.com`) through the **same `static_isp_us` pool** (while keeping `static.xx.fbcdn.net` and `js.stripe.com` on `direct`), preventing login/session IP splits that trigger Meta checkpoints or Waitlist screens.
> - See [`modules/proxy-guard/config.example.json`](../modules/proxy-guard/config.example.json) for the complete IP-aligned preset.

#### Recommended 3-Tier Solution Architecture

| Tier | Approach | GB Saved | TLS Fingerprint | Best For |
| :--- | :--- | :---: | :---: | :--- |
| **Group 1 (Recommended)** | **Domain Split Routing (`REJECT` / `DIRECT` / `Upstream`)** | **70% – 90%+** | **100% Preserved** | Headless browsers & strict anti-bot targets (`services.domain.example`, `app.example`, `auth.meta.com`) |
| **Group 2** | **HTTP Client-Layer Caching** (`hishel`, `requests-cache`) | **50% – 85%** | **100% Preserved** | Pure REST API tools with repeated lookups (school/org search, metadata) |
| **Group 3 (Use with Care)** | **MITM Caching Proxy** (`mitmproxy-anycache`, `python-mitmcache`) | **60% – 80%** | **Altered (OpenSSL)** | Static/CDN hosts only — **must** exclude sensitive hosts via `--ignore-hosts` |

---

#### Group 1: Domain Split Routing (70–90% GB Saved, Intact TLS Fingerprint)

Route only sensitive domains through paid upstream proxies; **reject** trackers/fonts/ads and route public static CDNs **`DIRECT`** (0 GB paid proxy):

| Domain / Host Pattern | Recommended Route | Proxy Guard Action | Paid Proxy GB |
| :--- | :--- | :--- | :---: |
| `services.domain.example` | Paid Residential Proxy (e.g. DataImpulse / Oxylabs) | `ForwardUpstream` / `RoutePool` | Minimal (API/HTML only) |
| `app.example`, `auth.app.example`, `api.app.example` | Static US ISP / Residential Proxy | `ForwardUpstream` / `RoutePool` | Minimal (API/HTML only) |
| `auth.meta.com`, `m.stripe.com`, `challenges.cloudflare.com` | Paid Upstream Proxy | `ForwardUpstream` / `RoutePool` | Minimal |
| `static.xx.fbcdn.net`, `js.stripe.com`, public JS/CSS CDNs | **`DIRECT`** (Local network, SSRF-checked) | `BypassDirect` | **0 GB** |
| `scontent*.fbcdn.net`, `*.gvt1.com`, `fonts.gstatic.com`, trackers/ads | **`REJECT`** (204 / 403 CONNECT / Stub) | `Block204` / `MockScript` | **0 GB** |

**Dynamic Split Routing in Proxy Guard:**
Add custom `DIRECT` bypass domains dynamically via REST API or MCP (`configure_rules` / `proxy-guard__configure_rules`):
```bash
curl -X POST http://127.0.0.1:28130/custom/proxy-guard/rules \
  -H "Content-Type: application/json" \
  -d '{
    "add_direct_bypass_domains": ["cdn.jsdelivr.net", "cdnjs.cloudflare.com", "unpkg.com"]
  }'
```

**Open-Source Local Split-Router Alternatives (Standalone / Multi-Upstream):**
- **`MetaCubeX/mihomo`** *(Clash Meta core)*: Flexible `DOMAIN` / `DOMAIN-SUFFIX` rule engine (e.g., `services.domain.example` → DataImpulse proxy, `app.example` → Static US ISP, heavy CDNs/trackers → `DIRECT` or `REJECT`).
- **`apify/proxy-chain`** *(Node.js / TypeScript)*: Programmable local proxy server for scraping/automation with upstream HTTP/HTTPS/SOCKS5 chaining and dynamic per-request routing/blocking.
- **`go-gost/gost`** *(Go)*: Lightweight tunnel/proxy router with rule-based routing and basic forward/reverse proxy caching.

---

#### Group 2: HTTP Client-Layer Caching (Pure REST API Tools)

For tools calling REST APIs directly (such as repeated institution/school search endpoints or static configuration metadata), cache responses directly inside the HTTP client:
- **`karpetrosyan/hishel`** *(Python)*: Modern RFC 9111 HTTP caching for `httpx` and `requests` (both sync and async) backed by SQLite or Redis.
- **`requests-cache/requests-cache`** *(Python)*: Drop-in `CachedSession()` replacement for `requests.Session()` with automatic SQLite/Redis/file persistence and TTL / `Cache-Control` reuse.

---

#### Group 3: MITM Caching Proxy (Static/CDN Hosts Only)

When a language-agnostic caching proxy is needed in front of an upstream proxy to cache static JS, CSS, and JSON responses:
- **`investigativedata/mitmproxy-anycache`**: `mitmproxy` addon (with Docker image) caching responses by MIME type to file or Redis backends.
- **`kitsuyui/python-mitmcache`**: Lightweight `mitmproxy` addon for local HTTP/HTTPS response caching.

> [!CAUTION]
> **TLS Fingerprint Warning (`mitmproxy --mode upstream`):**
> Decrypting HTTPS via MITM terminates the browser's TLS connection and opens a new TLS handshake using `mitmproxy`'s OpenSSL stack. Strict anti-bot systems such as **`services.domain.example`** and **`app.example`** inspect JA3/JA4 TLS fingerprints and may flag or block MITM traffic.
> - **Always exclude sensitive hosts** with `--ignore-hosts '^(services\.domain\.example|app\.example|.*\.app\.example|auth\.meta\.com):443$'`.
> - For browser automation, prefer **Group 1 (non-MITM local proxy split routing)** combined with a **persistent browser disk cache** (see [Playwright Integration Guide](./PLAYWRIGHT_INTEGRATION.md#40-recommended-alternative-persistent-disk-cache--local-proxy-split-routing)).

---

## 4. Automation Tool Integration Examples

> 💡 **Dedicated Playwright Guide**: For in-depth recipes including in-browser route mocking, Python async flows, CI test runner configuration, and dynamic proxy rotation, see the dedicated [**Playwright Integration Guide**](./PLAYWRIGHT_INTEGRATION.md).

### 4.1 Playwright (TypeScript / Node.js)

Configure Playwright to route all browser traffic through Proxy Guard on `http://127.0.0.1:3128` using `proxy.username` routing (never `extraHTTPHeaders`, which leaks custom headers to HTTPS targets):

```typescript
import { chromium } from 'playwright';

async function run() {
  const browser = await chromium.launch({
    headless: true,
    proxy: {
      server: 'http://127.0.0.1:3128',
      username: '~US~session-worker-42~clean',
      password: process.env.PROXY_GUARD_PROXY_PASSWORD || 'x',
    },
    args: [
      // Recommended flags to disable internal browser noise & WebRTC leaks at launch
      '--disable-background-networking',
      '--disable-component-update',
      '--disable-default-apps',
      '--no-default-browser-check',
      '--disable-sync',
      '--disable-features=OptimizationHints,TranslateUI,MediaRouter',
      '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
      '--enforce-webrtc-ip-permission-check',
    ],
  });

  const context = await browser.newContext();
  const page = await context.newPage();
  await page.goto('https://content.domain.example/verify');

  console.log('Page loaded with zero wasted bandwidth!');
  await browser.close();
}

run();
```

### 4.2 Playwright (Python)

```python
import os
from playwright.sync_api import sync_playwright

with sync_playwright() as p:
    browser = p.chromium.launch(
        headless=True,
        proxy={
            "server": "http://127.0.0.1:3128",
            "username": "~~profile-01~clean",
            "password": os.environ.get("PROXY_GUARD_PROXY_PASSWORD", "x"),
        },
        args=[
            "--disable-background-networking",
            "--disable-component-update",
            "--disable-default-apps",
            "--no-default-browser-check",
            "--disable-sync",
        ],
    )
    context = browser.new_context()
    page = context.new_page()
    page.goto("https://quotes.toscrape.com")
    print(page.title())
    browser.close()
```

### 4.3 Puppeteer (Node.js)

```javascript
const puppeteer = require('puppeteer');

(async () => {
  const browser = await puppeteer.launch({
    headless: 'new',
    args: [
      '--proxy-server=http://127.0.0.1:3128',
      '--disable-background-networking',
      '--disable-component-update',
    ],
  });

  const page = await browser.newPage();
  await page.authenticate({
    username: 'auto',
    password: process.env.PROXY_GUARD_PROXY_PASSWORD || 'x',
  });
  await page.goto('https://example.com');
  await browser.close();
})();
```

### 4.4 cURL / Direct Scraping (Python Requests)

```python
import os
from urllib.parse import quote
import requests

pw = quote(os.environ.get("PROXY_GUARD_PROXY_PASSWORD", "x"), safe="")
proxy_url = f"http://~~scraper-001~clean:{pw}@127.0.0.1:3128"
proxies = {
    "http": proxy_url,
    "https": proxy_url,
}

response = requests.get("https://quotes.toscrape.com", proxies=proxies, timeout=15)
print("Status:", response.status_code)
```

---

## 5. Model Context Protocol (MCP) Tools for AI Agents

Proxy Guard exposes all 17 MCP tools **unprefixed** on its isolated MCP server (`POST /mcp/proxy-guard`, `GET /mcp/proxy-guard/sse`, `POST /mcp/proxy-guard/t/<token>`, `POST /custom/proxy-guard/mcp`, or `toolcase-gateway --mcp --module proxy-guard`), and **prefixed** as `proxy-guard__<tool>` on the global gateway endpoint (`POST /mcp`):

| Tool Name | Purpose | Key Arguments |
| :--- | :--- | :--- |
| `proxy-guard__evaluate_url` | Evaluates a single URL and reports whether it will be mocked, blocked, direct-bypassed, or forwarded. | `url`, `method`, `resource_type` |
| `proxy-guard__optimize_flow` | Analyzes a complete batch of HTTP requests or HAR 1.2 log entries and computes exact MB and dollar savings. | `requests` (Array of `{url, size_bytes}` or HAR entries) |
| `proxy-guard__add_upstream_proxy` | Dynamically registers one or multiple paid upstream proxies into the rotation pool. | `url`, `name`, `country`, `region`, `region_only`, `tags`, `proxies` |
| `proxy-guard__list_upstream_proxies` | Lists all registered upstream proxies with credentials securely masked. | *(none)* |
| `proxy-guard__remove_upstream_proxy` | Unregisters one (`id`) or multiple (`ids`) proxies from the pool. | `id`, `ids` |
| `proxy-guard__update_upstream_proxy` | Edits an existing upstream proxy record while preserving health counters. | `id`, `name`, `pool_name`, `country`, `region`, `enabled`, `reset_health` |
| `proxy-guard__batch_update_proxies` | Bulk-updates pool, country, tags, enabled state, or health across multiple proxies. | `ids`, `updates`, `pool_name`, `country`, `enabled`, `reset_health` |
| `proxy-guard__range_check_proxies` | Expands a host/IP range, probes reachability/exit IPs concurrently, and registers healthy hosts. | `server_address` / `url`, `add_healthy`, `round_robin` |
| `proxy-guard__set_rotation_strategy` | Updates rotation strategy (`cost_bandit`, `p2c_peak_ewma`, `dynamic_clean`, `clean_strict`, `round_robin`, `sticky_session`, `lowest_failures`, `random`). | `strategy` |
| `proxy-guard__get_next_proxy` | Selects the next healthy upstream proxy according to strategy and filters. | `country`, `region`, `session_id`, `strategy`, `dynamic_clean`, `pool`, `provider` |
| `proxy-guard__test_proxy` | Sends a live SSRF-protected probe through a proxy ID, ad-hoc URL, or next Round-Robin proxy. | `id`, `url`, `target_url`, `timeout_secs` |
| `proxy-guard__get_metrics` | Returns cumulative metrics on bytes saved, RESI savings, blocked requests, per-pool bytes, and USD saved. | *(none)* |
| `proxy-guard__get_request_logs` | Retrieves live ring-buffer logs of intercepted requests and cumulative request reduction percentage. | `limit` (optional integer, default 50) |
| `proxy-guard__configure_rules` | Toggles rule categories or configures custom whitelist, block, direct-bypass, pool-route, and cache rules. | `block_analytics`, `block_ads`, `add_whitelist_domains`, `add_blocked_domains`, `add_direct_bypass_domains`, `add_pool_routes`, `default_route`, `cache` |
| `proxy-guard__generate_script` | Outputs ready-to-use interceptor code for Playwright, Puppeteer, or mitmproxy. | `target` (`playwright_ts`, `playwright_py`, `puppeteer_ts`, `mitmproxy_py`) |
| `proxy-guard__chat` | OpenAI-compatible natural-language query interface for pool health and URL disposition. | `prompt`, `messages` |
| `proxy-guard__list_models` | Lists OpenAI-compatible models exposed by Proxy Guard. | *(none)* |

---

## 6. Running and Testing the Module

### 6.1 Starting the Proxy Guard Listener

Execute `run.sh` with `--proxy-port`:

```bash
# Start on port 3128 and forward allowed traffic to an upstream proxy
./modules/proxy-guard/run.sh --proxy-port 3128 --upstream "http://user:pass@proxy.example.com:7777"
```

### 6.2 Verifying Interception

1. **Verify Analytics Mocking (Plain HTTP)**:
   ```bash
   curl -i -x "http://auto:${PROXY_GUARD_PROXY_PASSWORD:-x}@127.0.0.1:3128" http://www.google-analytics.com/analytics.js
   ```
   *Expected Response: HTTP 200 OK with harmless `window.ga` / `window.gtag` / `window.dataLayer` stub and 0 bytes forwarded upstream.*

2. **Verify Browser Bloat Blocking**:
   ```bash
   curl -i -x "http://auto:${PROXY_GUARD_PROXY_PASSWORD:-x}@127.0.0.1:3128" http://edgedl.me.gvt1.com/update
   ```
   *Expected Response: HTTP 204 No Content (or HTTP 403 Forbidden at `CONNECT` for HTTPS bloat hosts).*

3. **Verify Upstream Forwarding for Core Sites**:
   ```bash
   curl -i -x "http://auto:${PROXY_GUARD_PROXY_PASSWORD:-x}@127.0.0.1:3128" https://quotes.toscrape.com
   ```
   *Expected Response: HTTP 200 OK forwarded through the selected healthy proxy in the pool.*

4. **Verify Real-Time Metrics & Reduction Logs (via Toolcase Gateway `:28130`)**:
   ```bash
   # Cumulative counters
   curl -s http://127.0.0.1:28130/custom/proxy-guard/metrics

   # Live intercepted request logs & reduction percentage
   curl -s "http://127.0.0.1:28130/custom/proxy-guard/logs?limit=10"

   # Clear logs buffer
   curl -s -X POST http://127.0.0.1:28130/custom/proxy-guard/logs/clear
   ```

---

## 7. `v1.66.0` – `v1.69.0` Production Architecture Updates

1. **RESI-Only Bandwidth Optimization (`v1.69.0`, `resi_only_optimization: true`)**:
   - `Block204`, `MockScript`, Layer-2 streaming MIME Guard, `TunnelBudgetPolicy`, `resi_bytes_saved` / `resi_cost_saved_usd`, and routine request-log writes (`LEASE`, `Report OK`, `Forwarded (Upstream)`) execute **exclusively** on metered `RESI` pools (`residential`, `resi`, `mobile`, `bifrost`, `oxylabs`).
   - Unmetered `static_ip`, `static_isp`, `vpn`, and `datacenter` traffic flows unthrottled without inflating residential savings metrics, while `/custom/proxy-guard/metrics` and `#resi-efficiency` report exact `RESI Used vs. RESI Saved` figures.
2. **`:3128` Daemon vs. `stdio-stream` Worker Isolation (`v1.68.1+`)**:
   - Dedicated `proxy-guard-proxy.service` (`--proxy-port 3128`) owns port `3128` with fail-fast `exit(1)` on bind conflicts and `BinaryIdentityWatcher` hot-reload, while gateway `stdio-stream` workers skip binding `:3128` and share live state through SQLite `mod_proxy_guard__*`.
3. **8 Rotation Strategies & Auto-Region `https://` Gateways (`v1.66.0`–`v1.68.2`)**:
   - Adds `cost_bandit` (UCB cost/latency/reliability bandit), `p2c_peak_ewma` (Power-of-Two-Choices Peak-EWMA), and `clean_strict`, plus kernel `poll`/`splice` zero-copy tunneling, prewarmed TLS/SOCKS5 pools, Happy-Eyeballs hedged dialing, and multi-record PQ-TLS SNI inspection.
   - Auto-detects `https://` regional gateways (`na1.px.enzonic.com` -> `region: "NA"`, `region_only: true`, `country: null`) and strictly excludes `region_only` proxies whenever a specific `country` filter is requested.
4. **Separate Isolated Per-Module MCP (`/mcp/proxy-guard`, `toolcase-gateway v0.17.0+` / `v0.18.1+`)**:
   - Connect agents directly to `POST /mcp/proxy-guard` (unprefixed 17 tools, `GW_MCP_KEY_PROXY_GUARD` scoped auth, `/mcp/proxy-guard/t/<token>` headerless path-token support) in addition to global `POST /mcp` (`proxy-guard__<tool>`).
