# Meta Business Suite / Facebook Creator Studio Adapter (`facebook-suite` `v1.3.3`)

The **Meta Business Suite / Facebook Creator Studio Adapter** is an out-of-process personal module addon for **Toolcase Gateway**. It bridges the gateway with Meta Business Suite, Facebook Creator Studio, and Meta's resumable video upload (`rupload`) services.

---

## 1. Features & Capabilities

- **1-Click HAR Import**: Drag-and-drop or upload `download-facebook.har` to auto-extract authenticated session credentials (`__user`, `av`, `target_id`, `__bid`, `fb_dtsg`, `jazoest`, `lsd`, `Cookie`, and `User-Agent`).
- **Resumable Chunked Video Upload**: Implements Meta's multi-step video upload workflow:
  1. `init_upload`: Initializes composer upload session and retrieves upload parameters.
  2. `requests/start`: Registers file size, extension, and retrieves `upload_session_id` and byte offsets.
  3. `rupload`: Streams chunked binary data (`application/octet-stream`) to `rupload.facebook.com`.
  4. `requests/receive`: Commits upload partition offsets and verifies integrity.
- **Reel & Story Publishing**: Publishes video posts, reels, and stories directly via GraphQL (`BusinessComposerStoryCreationMutation`) and direct Graph Video API.
- **Video & Post Scheduling**: Schedule posts from 10 minutes to 75 days in advance using `scheduled_publish_time`.
- **Default Auto-Translation & AI Dubbing**: Multi-language video translation enabled by default across 14 languages (`translatedAudioMetadata`). See [Scheduling & Auto-Translation Guide](../../docs/SCHEDULING_AND_AUTO_TRANSLATE_GUIDE.md).
- **Scopes & Account Discovery**: Inspects connected Facebook Pages and business accounts.
- **Embedded Web UI**: Self-contained, responsive dashboard served at `GET /custom/facebook/ui`.
- **Clean Architecture & Zero Rust Dependency**: Entirely decoupled in `modules/facebook-suite/`, adhering to inward dependency rules and module ceilings ($\le 450$ lines).

---

## 2. File Organization (Clean Architecture)

```text
modules/facebook-suite/
├── module.json                # Declarative manifest (namespace: /custom/facebook)
├── run.sh                     # Executable launcher (chmod +x)
├── adapter.py                 # Interface adapter for stdio-stream JSON protocol
├── config.json                # Local session credentials and state (git-ignored)
├── README.md                  # This documentation
├── facebook_suite/            # Concentric architecture package
│   ├── __init__.py            # Facade re-exports
│   ├── domain.py              # Pure domain entities, HAR parser, and jazoest derivation
│   ├── client.py              # Application service: HTTP client and GraphQL executor
│   ├── upload.py              # Application service: Chunked video upload orchestrator
│   └── ui.py                  # Presentation layer: Responsive HTML5/CSS/JS dashboard
└── tests/                     # Unit & integration test suite
    ├── test_domain.py         # HAR extraction and domain rule tests
    ├── test_client.py         # Application client and masking tests
    ├── test_upload.py         # Video upload session and offset tests
    └── test_adapter.py        # Protocol adapter route dispatch tests
```

---

## 3. Endpoints & API Reference

All routes are mounted under `/custom/facebook/*`:

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/custom/facebook/health` | Gateway health & diagnostic probe (`status: "healthy"`, `version: "1.3.3"`) |
| `POST` | `/custom/facebook/mcp` | Standalone Streamable HTTP MCP JSON-RPC 2.0 (`2024-11-05`..`2025-11-25`, single & batch `[...]`, `DELETE -> 204`) |
| `GET` | `/custom/facebook/mcp/sse` | Standalone MCP SSE discovery endpoint (`event: endpoint`) |
| `GET` | `/custom/facebook/` or `/ui` | Embedded HTML5 Web UI configuration page |
| `GET` | `/custom/facebook/v1/status` | Current module status and masked credentials |
| `GET` | `/custom/facebook/v1/config` | View active module configuration |
| `POST` | `/custom/facebook/v1/config` | Update module configuration manually |
| `POST` | `/custom/facebook/v1/config/har` | Upload `.har` capture to auto-extract credentials |
| `GET` | `/custom/facebook/v1/scopes` | List accessible Facebook Pages and identities |
| `POST` | `/custom/facebook/v1/upload/init` | Initialize video upload with Meta |
| `POST` | `/custom/facebook/v1/upload/start` | Start upload session and get chunk offsets |
| `POST` | `/custom/facebook/v1/upload/chunk` | Upload binary chunk (base64) for active session |
| `POST` | `/custom/facebook/v1/upload/video` | One-shot upload and publish video pipeline |
| `POST` | `/custom/facebook/v1/upload/finish` | Finalize video upload |
| `POST` | `/custom/facebook/v1/publish` | Publish Video Reel, Story, or Post |
| `GET` | `/custom/facebook/v1/models` | OpenAI-compatible models endpoint |
| `POST` | `/custom/facebook/v1/chat/completions` | OpenAI-compatible chat completions interface |

---

## 4. HAR Import & Credential Extraction

To authenticate with Meta Business Suite without manual API token generation:
1. Open **Meta Business Suite** (`business.facebook.com`) in your browser.
2. Open DevTools (`F12`), switch to the **Network** tab.
3. Perform a video or reel upload draft.
4. Export the network traffic as a HAR file (`download-facebook.har`).
5. Upload the file to the embedded UI at `http://127.0.0.1:28130/custom/facebook/ui` or submit via curl:

```bash
curl -X POST http://127.0.0.1:28130/custom/facebook/v1/config/har \
  -H "Content-Type: application/json" \
  --data-binary @target/download-facebook.har
```

The adapter extracts `user_id`, `actor_id`, `target_id`, `__bid`, `fb_dtsg`, `lsd`, and computes the valid `jazoest` checksum automatically.

---

## 5. Separate Isolated Per-Module MCP Server (`toolcase-gateway v0.17.0+` / `v0.18.1+`)

`facebook-suite` (`v1.3.3`) exposes its own **isolated, zero-leakage MCP control plane** (`serverInfo.name = "toolcase-gateway/facebook-suite"`) compliant with MCP specifications **`2024-11-05`**, **`2025-03-26`**, **`2025-06-18`**, and **`2025-11-25`** (JSON-RPC 2.0 single & batch requests, `202 Accepted` notifications, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`).

| Transport Mode | Endpoint / Command | Tool Naming & Isolation |
| :--- | :--- | :--- |
| **Isolated Streamable HTTP (Recommended)** | `POST /mcp/facebook-suite` (`DELETE /mcp/facebook-suite` -> `204`) | **Unprefixed** tools; zero `gateway_*` admin or sibling module leakage |
| **Isolated Legacy SSE** | `GET /mcp/facebook-suite/sse` + `POST /mcp/facebook-suite/messages?sessionId=<uuid>` | **Unprefixed**; SSE `sessionId` bound strictly to `facebook-suite` (`403` on cross-scope reuse) |
| **Headerless Web-Client Path-Token** | `POST /mcp/facebook-suite/t/<TOKEN>` and `GET /mcp/facebook-suite/t/<TOKEN>/sse` | **Unprefixed**; path token redacted as `/t/[MASKED]` in gateway access logs |
| **Direct Standalone Module MCP** | `POST /custom/facebook/mcp` | **Unprefixed**; handled directly by the `facebook-suite` process |
| **Local IDE `stdio` CLI** | `toolcase-gateway --mcp --module facebook-suite` | **Unprefixed** JSON-RPC 2.0 over `stdin`/`stdout` |
| **Global Aggregated Gateway MCP** | `POST /mcp` and `GET /mcp/sse` | **Prefixed** as `facebook-suite__<tool_name>` alongside other enabled modules |

### Scoped Authentication & Security Controls

- **Least-Privilege Module Token**: Issue a token restricted exclusively to `facebook-suite` via `GW_MCP_KEY_FACEBOOK_SUITE=<secret>` or `GW_MCP_MODULE_KEYS="facebook-suite:<secret>"`. Verified in fixed-iteration constant time; using this token on global `/mcp`, `/api/v1/*`, or another module returns **`HTTP 403 Forbidden`**.
- **Direct Loopback vs. Reverse-Proxy Enforcement (`GW_TRUST_LOOPBACK=true`)**: Direct `127.0.0.1` / `::1` callers without reverse-proxy headers (`Cf-Connecting-Ip`, `Cf-Ray`, `X-Forwarded-For`, `Forwarded`) are trusted locally when `GW_TRUST_LOOPBACK=true`, while external / Cloudflare Tunnel callers must authenticate via `Authorization: Bearer <TOKEN>`, `X-API-Key: <TOKEN>`, or `/mcp/facebook-suite/t/<TOKEN>`.
- **DNS-Rebinding & Argument Guards**: Browser `Origin` headers must match loopback or `GW_MCP_ALLOWED_ORIGINS` (`403` otherwise), unsupported `MCP-Protocol-Version` headers return `400`, and all `tools/call` payloads enforce JSON Schema + recursive NUL-byte (`\0`) rejection (`-32602`).

```json
{
  "mcpServers": {
    "facebook-suite": {
      "type": "streamable-http",
      "url": "https://gateway.genrostore.com/mcp/facebook-suite",
      "headers": {
        "Authorization": "Bearer <GW_MCP_KEY_FACEBOOK_SUITE>"
      }
    }
  }
}
```

### Complete 4-Tool MCP Catalog

| Unprefixed Tool (`/mcp/facebook-suite`) | Required Args | Key Optional Parameters | Description |
| :--- | :--- | :--- | :--- |
| `get_status` | *(none)* | *(none)* | Retrieve masked Meta Business Suite configuration, readiness, and active Page/Actor IDs. |
| `get_scopes` | *(none)* | *(none)* | List connected Facebook Pages, scopes, and publishing capabilities. |
| `publish_status` | `message` | `target_id`, `scheduled_publish_time` | Publish or schedule a text feed post on the configured Facebook Page. |
| `delete_object` | `object_id` | *(none)* | Delete a Facebook post or video object by ID. |

---

## 6. Testing

Run the test suite:

```bash
PYTHONPATH=modules/facebook-suite python3 -m unittest discover -s modules/facebook-suite/tests
```
