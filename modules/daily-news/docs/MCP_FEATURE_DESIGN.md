# Daily News Module (`v1.22.9`) — MCP Feature Design & Isolated Control Plane

`daily-news` exposes all 11 content discovery, 6-beat engineering storyboard verification, production handoff, and publish-idempotency tools across **both** its dedicated isolated MCP control plane (`/mcp/daily-news`) and the global aggregated gateway plane (`/mcp`).

## Separate Isolated Per-Module MCP Server (`toolcase-gateway v0.17.0+` / `v0.18.1+`)

`daily-news` (`v1.22.9`) exposes its own **isolated, zero-leakage MCP control plane** (`serverInfo.name = "toolcase-gateway/daily-news"`) compliant with MCP specifications **`2024-11-05`**, **`2025-03-26`**, **`2025-06-18`**, and **`2025-11-25`** (JSON-RPC 2.0 single & batch requests, `202 Accepted` notifications, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`).

| Transport Mode | Endpoint / Command | Tool Naming & Isolation |
| :--- | :--- | :--- |
| **Isolated Streamable HTTP (Recommended)** | `POST /mcp/daily-news` (`DELETE /mcp/daily-news` -> `204`) | **Unprefixed** tools; zero `gateway_*` admin or sibling module leakage |
| **Isolated Legacy SSE** | `GET /mcp/daily-news/sse` + `POST /mcp/daily-news/messages?sessionId=<uuid>` | **Unprefixed**; SSE `sessionId` bound strictly to `daily-news` (`403` on cross-scope reuse) |
| **Headerless Web-Client Path-Token** | `POST /mcp/daily-news/t/<TOKEN>` and `GET /mcp/daily-news/t/<TOKEN>/sse` | **Unprefixed**; path token redacted as `/t/[MASKED]` in gateway access logs |
| **Direct Standalone Module MCP** | `POST /custom/daily-news/mcp` | **Unprefixed**; handled directly by the `daily-news` process |
| **Local IDE `stdio` CLI** | `toolcase-gateway --mcp --module daily-news` | **Unprefixed** JSON-RPC 2.0 over `stdin`/`stdout` |
| **Global Aggregated Gateway MCP** | `POST /mcp` and `GET /mcp/sse` | **Prefixed** as `daily-news__<tool_name>` alongside other enabled modules |

### Scoped Authentication & Security Controls

- **Least-Privilege Module Token**: Issue a token restricted exclusively to `daily-news` via `GW_MCP_KEY_DAILY_NEWS=<secret>` or `GW_MCP_MODULE_KEYS="daily-news:<secret>"`. Verified in fixed-iteration constant time; using this token on global `/mcp`, `/api/v1/*`, or another module returns **`HTTP 403 Forbidden`**.
- **Direct Loopback vs. Reverse-Proxy Enforcement (`GW_TRUST_LOOPBACK=true`)**: Direct `127.0.0.1` / `::1` callers without reverse-proxy headers (`Cf-Connecting-Ip`, `Cf-Ray`, `X-Forwarded-For`, `Forwarded`) are trusted locally when `GW_TRUST_LOOPBACK=true`, while external / Cloudflare Tunnel callers must authenticate via `Authorization: Bearer <TOKEN>`, `X-API-Key: <TOKEN>`, or `/mcp/daily-news/t/<TOKEN>`.
- **DNS-Rebinding & Argument Guards**: Browser `Origin` headers must match loopback or `GW_MCP_ALLOWED_ORIGINS` (`403` otherwise), unsupported `MCP-Protocol-Version` headers return `400`, and all `tools/call` payloads enforce JSON Schema + recursive NUL-byte (`\0`) rejection (`-32602`).

```json
{
  "mcpServers": {
    "daily-news": {
      "type": "streamable-http",
      "url": "https://gateway.genrostore.com/mcp/daily-news",
      "headers": {
        "Authorization": "Bearer <GW_MCP_KEY_DAILY_NEWS>"
      }
    }
  }
}
```

## 1. Exposed MCP Tools (11 Tools)

| Unprefixed Tool (`/mcp/daily-news`) | Required Args | Key Optional Parameters | Description |
| :--- | :--- | :--- | :--- |
| `discover_candidates` | *(none)* | `topics`, `from_date`, `to_date`, `sources`, `limit` | Discover and score fresh tech and AI news candidates filtered by topic, date window, and quality thresholds. |
| `get_candidate` | `candidate_id` | *(none)* | Retrieve full candidate details, research evidence fields, and publication metadata by candidate ID. |
| `enrich_candidate` | `candidate_id` | `override_url`, `claims`, `visual_evidence` | Enrich a candidate article with captured primary source snapshot, structured claims, and visual evidence. |
| `verify_research_readiness` | `candidate_id` | *(none)* | Score video production readiness (VIDEO_READY, NEEDS_RESEARCH, NEEDS_VERIFICATION, NEEDS_VISUAL_EVIDENCE) with strict evidence grounding. |
| `verify_production_handoff` | `candidate_id` | *(none)* | Verify candidate VIDEO_READY readiness, freshness, and perform atomic claim for production handoff. |
| `release_production_handoff` | `candidate_id`, `token` | `reason` | Release an active production handoff reservation using its secret reservation token, returning the candidate to the available pool. |
| `commit_production_handoff` | `candidate_id`, `token` | `idempotency_key` | Commit an active production handoff reservation as PUBLISHED using its secret reservation token, permanently completing the handoff lifecycle. |
| `check_publish_idempotency` | `key` | *(none)* | Check if an idempotency key was previously recorded for a candidate and publishing action. |
| `register_publish_idempotency` | `key`, `candidate_id` | `action` | Record an idempotency key before initiating an external publish/upload action, guaranteeing exactly-once execution. |
| `get_evidence_snapshot` | `sha256` | *(none)* | Fetch the immutable, SHA-256 content-addressed text snapshot of a captured primary or secondary source. |
| `get_discussion` | `url_or_id` | `limit` | Retrieve community reactions, commentary trees, and sentiment for a news story (explicitly marked as community opinion, not factual support). |

## 2. Clean Architecture Dispatching & Security Guards

- **Pure Domain Isolation**: `src/mcp/` adapts JSON-RPC 2.0 `initialize` (`2024-11-05`–`2025-11-25`), `tools/list`, `tools/call`, `resources/list`, and `prompts/list` onto inbound traits in `src/ports.rs` without leaking transport types into `src/domain.rs`.
- **SSRF & Snapshot Traversal Guards**: `override_url` / `url` inputs enforce `is_safe_url()` (blocking loopback, RFC 1918, link-local, and non-HTTPS schemes), and `get_evidence_snapshot` validates strict 64-char hex SHA-256 identifiers against SQLite (`gateway.db`) or bounded `.state/evidence/` paths.
- **File Size Governance**: All Rust source files remain modularized well below crate file-length ceilings with zero `clippy` or SonarCloud warnings.
