# Toolcase Gateway Modules — Native Model Context Protocol (MCP) Feature Design

This document establishes the official architectural specification, Clean Architecture layer separation, and implementation blueprint for native **Model Context Protocol (MCP)** tool and resource support across Toolcase Gateway modules, featuring the primary implementation reference for [`modules/daily-news`](../modules/daily-news).

---

## 1. Executive Summary & Context

**Toolcase Gateway** serves as a high-performance, modular AI agent proxy and tool runtime. Through native MCP integration, any platform module can expose its domain capabilities, discovery feeds, research packages, and verification pipelines directly to AI agents (such as Antigravity, Claude Desktop, Cursor, or autonomous agent loops) via standard MCP interfaces:

- **Universal Multi-Transport**: Agents communicate with the gateway via stdio (`--mcp`), Streamable HTTP (`POST /mcp`), or Server-Sent Events (`GET /mcp/sse`).
- **Extensible Module Aggregation**: Modules declare domain tools via `module.json`'s `tools` array; the gateway dynamically namespaces (`<module_id>__<tool_name>`) and mounts them into `tools/list`.
- **Zero-Async Synchronous Execution**: Modules run as isolated, out-of-process native Rust binaries communicating over standard Unix stdio streams, strictly bounded to a 30-second execution timeout.
- **Clean Architecture Decoupling**: High-level domain business logic and entities remain 100% pure and decoupled from MCP wire schemas and JSON-RPC framing.

---

## 2. Clean Architecture & Domain-Driven Design (DDD)

Adhering strictly to Clean Architecture (Inward Dependency Rule) and DDD, MCP tool handling is divided into distinct concentric layers:

```mermaid
flowchart TD
    subgraph L4["Frameworks & Drivers (External / Wire)"]
        A["Toolcase Gateway (Host Process)"] -->|"stdio JSON-RPC (POST /tools/call)"| B["main.rs & handlers/mod.rs (Process Event Loop)"]
        C["AI Agent Client (Stdio / HTTP / SSE)"] --> A
    end

    subgraph L3["Interface Adapters"]
        B --> D["mcp/mod.rs & mcp/tools.rs (MCP Tool Dispatcher & Presenter)"]
        D --> E["mcp_schema.rs & rpc.rs (Schema Catalog & Serialization)"]
        D --> F["storage/ (SQLite gateway.db & File Snapshot I/O)"]
    end

    subgraph L2["Application Business Rules (Use Cases)"]
        D --> G["service.rs & service/ (DailyNewsService Orchestrator)"]
        G --> H["discovery.rs (Cascading Discovery & Date/Topic Filtering)"]
        G --> I["enrichment.rs (Source Capture & Claim Extraction)"]
        G --> J["research_readiness/ (Verification & Readiness Scoring)"]
    end

    subgraph L1["Enterprise Business Rules (Domain Core)"]
        G --> K["domain.rs & domain/ (NormalizedCandidate, GroundingEvidence)"]
        K --> L["url.rs (SSRF Protection & Deterministic Hashes)"]
        K --> M["date.rs (Publication Freshness & UTC Epochs)"]
        G --> N["ports.rs (Inbound/Outbound Port Traits)"]
    end
```

### 2.1. Layer Responsibilities

1. **Domain Core Layer (`domain.rs`, `domain/`, `ports.rs`)**:
   - Pure domain entities (`NormalizedCandidate`, `ClaimEvidence`, `VisualEvidence`, `ResearchReadiness`).
   - Domain port traits (`FeedProvider`, `StoragePort`, `DiscussionPort`, `SourceCapturePort`).
   - Zero awareness of MCP, HTTP headers, JSON-RPC envelopes, or stdio framing.
2. **Application / Use Cases Layer (`service.rs`, `service/`, `enrichment.rs`, `research_readiness/`)**:
   - Executes domain business operations:
     - `discover(topics, date_range, limit, curated)`
     - `get_candidate(candidate_id)`
     - `enrich_candidate(candidate_id, override_url, claims, visuals)`
     - `evaluate_readiness_with_snapshot_store(...)`
     - `verify_production_handoff(...)` / `release_production_handoff(...)` / `commit_production_handoff(...)`
     - `check_publish_idempotency(...)` / `register_publish_idempotency(...)`
     - `get_evidence_snapshot(sha256)`
   - Pure business logic, independent of whether the caller is a REST client, HTML UI, or an AI Agent calling an MCP tool.
3. **Interface Adapter Layer (`mcp/mod.rs`, `mcp/tools.rs`, `mcp_schema.rs`, `rpc.rs`)**:
   - **Inbound MCP Adapter**: Deserializes incoming `POST /tools/call` or JSON-RPC 2.0 `tools/call` payloads:
     ```json
     {
       "name": "discover_candidates",
       "tool": "discover_candidates",
       "arguments": { "topics": ["rust", "ai"], "limit": 5 }
     }
     ```
   - **Validation & Sanitization**: Validates parameters at the system boundary (fail-closed on unknown fields, malformed IDs, or path traversal).
   - **Outbound Presenter**: Maps domain entity results into standard MCP Content format:
     ```json
     {
       "content": [
         {
           "type": "text",
           "text": "{\"count\": 1, \"items\": [...]}"
         }
       ]
     }
     ```
4. **Frameworks & Drivers Layer (`main.rs`, `handlers/mod.rs`, `run.sh`)**:
   - Stdio event loop reading one JSON request per line from stdin and flushing formatted JSON responses to stdout.
   - Bounded execution with immediate fail-closed error propagation.

---

## 3. Declarative Manifest Specification (`module.json`)

Modules declare their explicit MCP toolset in `module.json` via the `tools` array using standard JSON Schema. When registered in Toolcase Gateway, these tools are automatically namespaced with the prefix `daily-news__`.

```json
{
  "id": "daily-news",
  "name": "Daily News & Content Discovery Service",
  "short_name": "Daily News",
  "version": "1.22.9",
  "namespace": "/custom/daily-news",
  "entrypoint": "run.sh",
  "protocol": "stdio-stream",
  "capabilities": [
    "news",
    "content_discovery",
    "chat_completions",
    "models",
    "redis",
    "reddit",
    "discussion",
    "source_capture",
    "research_readiness",
    "enrichment",
    "mcp"
  ],
  "tools": [
    {
      "name": "discover_candidates",
      "description": "Discover and score fresh tech and AI news candidates filtered by topic, date window, and quality thresholds.",
      "inputSchema": {
        "type": "object",
        "properties": {
          "topics": {
            "type": "array",
            "items": { "type": "string" },
            "description": "Optional list of topics (e.g. ['rust', 'llm', 'security'])"
          },
          "from_date": {
            "type": "string",
            "description": "ISO 8601 start date timestamp (e.g. '2026-11-01T00:00:00Z')"
          },
          "to_date": {
            "type": "string",
            "description": "ISO 8601 end date timestamp (e.g. '2026-11-04T00:00:00Z')"
          },
          "sources": {
            "type": "array",
            "items": { "type": "string" },
            "description": "Optional feed sources (e.g. ['hackernews', 'reddit'])"
          },
          "limit": {
            "type": "integer",
            "minimum": 1,
            "maximum": 50,
            "default": 10,
            "description": "Maximum number of candidate articles to return"
          }
        }
      }
    },
    {
      "name": "get_candidate",
      "description": "Retrieve full candidate details, research evidence fields, and publication metadata by candidate ID.",
      "inputSchema": {
        "type": "object",
        "properties": {
          "candidate_id": {
            "type": "string",
            "description": "Unique canonical candidate identifier (e.g. 'cand_0123456789abcdef')"
          }
        },
        "required": ["candidate_id"]
      }
    },
    {
      "name": "enrich_candidate",
      "description": "Enrich a candidate article with captured primary source snapshot, structured claims, and visual evidence.",
      "inputSchema": {
        "type": "object",
        "properties": {
          "candidate_id": { "type": "string", "description": "Candidate ID to enrich" },
          "override_url": {
            "type": "string",
            "description": "Optional explicit primary source URL if different from discovery canonical URL"
          },
          "claims": {
            "type": "array",
            "description": "List of grounded factual claims extracted from the article"
          },
          "visual_evidence": {
            "type": "array",
            "description": "List of validated visual assets (charts, diagrams, code blocks)"
          }
        },
        "required": ["candidate_id"]
      }
    },
    {
      "name": "verify_research_readiness",
      "description": "Score video production readiness (VIDEO_READY, NEEDS_RESEARCH, NEEDS_VERIFICATION, NEEDS_VISUAL_EVIDENCE) with strict evidence grounding.",
      "inputSchema": {
        "type": "object",
        "properties": {
          "candidate_id": {
            "type": "string",
            "description": "Candidate ID to evaluate for video production readiness"
          }
        },
        "required": ["candidate_id"]
      }
    },
    {
      "name": "verify_production_handoff",
      "description": "Verify candidate VIDEO_READY readiness, freshness, and perform atomic claim for production handoff.",
      "inputSchema": {
        "type": "object",
        "properties": {
          "candidate_id": {
            "type": "string",
            "description": "Unique candidate identifier to verify and claim for production handoff"
          }
        },
        "required": ["candidate_id"]
      }
    },
    {
      "name": "release_production_handoff",
      "description": "Release an active production handoff reservation using its secret reservation token, returning the candidate to the available pool.",
      "inputSchema": {
        "type": "object",
        "properties": {
          "candidate_id": { "type": "string" },
          "token": { "type": "string" },
          "reason": { "type": "string" }
        },
        "required": ["candidate_id", "token"]
      }
    },
    {
      "name": "commit_production_handoff",
      "description": "Commit an active production handoff reservation as PUBLISHED using its secret reservation token, permanently completing the handoff lifecycle.",
      "inputSchema": {
        "type": "object",
        "properties": {
          "candidate_id": { "type": "string" },
          "token": { "type": "string" },
          "idempotency_key": { "type": "string" }
        },
        "required": ["candidate_id", "token"]
      }
    },
    {
      "name": "check_publish_idempotency",
      "description": "Check if an idempotency key was previously recorded for a candidate and publishing action.",
      "inputSchema": {
        "type": "object",
        "properties": {
          "key": { "type": "string" }
        },
        "required": ["key"]
      }
    },
    {
      "name": "register_publish_idempotency",
      "description": "Record an idempotency key before initiating an external publish/upload action, guaranteeing exactly-once execution.",
      "inputSchema": {
        "type": "object",
        "properties": {
          "key": { "type": "string" },
          "candidate_id": { "type": "string" },
          "action": { "type": "string" }
        },
        "required": ["key", "candidate_id"]
      }
    },
    {
      "name": "get_evidence_snapshot",
      "description": "Fetch the immutable, SHA-256 content-addressed text snapshot of a captured primary or secondary source.",
      "inputSchema": {
        "type": "object",
        "properties": {
          "sha256": {
            "type": "string",
            "pattern": "^[a-fA-F0-9]{64}$",
            "description": "64-character hex SHA-256 hash of the snapshot artifact"
          }
        },
        "required": ["sha256"]
      }
    },
    {
      "name": "get_discussion",
      "description": "Retrieve community reactions, commentary trees, and sentiment for a news story (explicitly marked as community opinion, not factual support).",
      "inputSchema": {
        "type": "object",
        "properties": {
          "url_or_id": {
            "type": "string",
            "description": "Discussion URL or post ID (e.g. Hacker News story ID or Reddit permalink)"
          },
          "limit": {
            "type": "integer",
            "minimum": 1,
            "maximum": 100,
            "default": 20,
            "description": "Maximum number of comments to retrieve"
          }
        },
        "required": ["url_or_id"]
      }
    }
  ]
}
```

---

## 4. Gateway Wire Protocol & Stdio Execution

### 4.1. Request Flow

When an agent invokes tool `daily-news__discover_candidates`, the Toolcase Gateway executes the personal module over `stdio-stream`:

```text
Host Process (toolcase-gateway)                     Module Process (daily-news)
       │                                                          │
       │  POST /tools/call                                        │
       │  Header: x-mcp-tool: discover_candidates                 │
       │  Body: {"name":"discover_candidates",                    │
       │         "arguments":{"topics":["rust"]}}                 │
       ├─────────────────────────────────────────────────────────▶│
       │                                                          │ (Parse, Validate,
       │                                                          │  Execute Use Case)
       │  HTTP 200 OK                                             │
       │  {"content":[{"type":"text","text":"{...}"}]}            │
       │◀─────────────────────────────────────────────────────────┤
       │                                                          │
```

### 4.2. Stdio Request Framing

Toolcase Gateway transmits the request formatted as a single JSON line to the child process's standard input:

```json
{
  "method": "POST",
  "path": "/tools/call",
  "headers": [
    ["content-type", "application/json"],
    ["x-mcp-tool", "discover_candidates"]
  ],
  "body": "{\"name\":\"discover_candidates\",\"arguments\":{\"topics\":[\"rust\"],\"limit\":5}}"
}
```

### 4.3. Standard Tool Response Framing

The module responds on standard output with a single line JSON response:

```json
{
  "status": 200,
  "headers": [
    ["content-type", "application/json"]
  ],
  "body": "{\"content\":[{\"type\":\"text\",\"text\":\"{\\\"count\\\":1,\\\"items\\\":[...]}\"}]}"
}
```

### 4.4. Error Handling & Fail-Closed Semantics

When validation fails or an unknown tool is invoked, the module returns an MCP-compliant error response within a `400` (or `200` JSON-RPC 2.0 `result.isError: true`) envelope:

```json
{
  "status": 400,
  "headers": [
    ["content-type", "application/json"]
  ],
  "body": "{\"content\":[{\"type\":\"text\",\"text\":\"Error: Unknown or unsupported tool 'invalid_tool'\"}],\"isError\":true,\"is_error\":true}"
}
```

---

## 5. Security & Boundary Safeguards

1. **SSRF Mitigation (`url.rs`)**:
   - Any external URL provided in tool arguments (`override_url`, `url`) is verified via `is_safe_url()`.
   - Blocks private IP spaces (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`), loopback addresses (`127.0.0.0/8`, `::1`), and non-HTTP/HTTPS schemes.
2. **Path Traversal Protection (`storage/`)**:
   - Snapshots requested via `get_evidence_snapshot` must strictly match a 64-character alphanumeric hex pattern.
   - Evidence records are resolved strictly from SQLite (`gateway.db`) or bounded `.state/evidence/{sha256}.txt` fallback paths; relative directory traversal (`../`) is strictly rejected.
3. **Bounded Timeout & CPU Safety**:
   - Out-of-process execution is bounded to 30 seconds by the gateway host.
   - Processing is synchronous and memory-bounded without background thread leaks.

---

## 6. Implementation Blueprint

### 6.1. File Layout
```text
modules/daily-news/
├── module.json                  # Manifest with explicit 11-tool MCP catalog
├── src/
│   ├── mcp/
│   │   ├── mod.rs               # JSON-RPC 2.0 & /tools/call MCP envelope adapter
│   │   └── tools.rs             # Clean Architecture MCP tool dispatcher
│   ├── mcp_schema.rs            # Declarative MCP inputSchema definitions
│   ├── handlers/
│   │   └── mod.rs               # Wire router dispatching "/tools/call" -> mcp
│   ├── main.rs                  # Composition root & stdio-stream loop
│   ├── service.rs               # Pure application orchestrator (+ service/ submodules)
│   ├── domain.rs                # Pure domain entities (+ domain/ submodules)
│   └── ports.rs                 # Inbound & outbound traits
└── tests/
    └── test_mcp_tools.rs        # Automated MCP end-to-end integration tests
```

### 6.2. Sizing Compliance
- `src/mcp/mod.rs` & `src/mcp/tools.rs`: modularized below the 450-line file-size target.
- `src/handlers/mod.rs`: dispatches `"/tools/call"` and `"/tools/list"` cleanly while keeping `main.rs` focused on process composition.
- Preserves 100% backward compatibility for all existing HTTP and JSON-RPC endpoints.

---

## 7. Separate Isolated Per-Module MCP Control Planes (`toolcase-gateway v0.17.0+` / `v0.18.1+`)

In addition to the global aggregated `/mcp` plane (`<module_id>__<tool_name>`), Toolcase Gateway `v0.17.0+` exposes a **dedicated, zero-leakage MCP control plane for every registered personal and built-in module**:

### 7.1 Transport Matrix per Module (`McpScope::Module(id)`)

- **Streamable HTTP (`2024-11-05` .. `2025-11-25`)**:
  - `POST /mcp/<module_id>` — JSON-RPC 2.0 single & batch (`[...]`) requests (`initialize`, `ping`, `tools/list`, `tools/call`, `resources/list`, `resources/read`, `prompts/list`, `completion/complete`, `logging/setLevel`); JSON-RPC notifications return `202 Accepted`.
  - `DELETE /mcp/<module_id>` — Terminates `?sessionId=<uuid>` / `Mcp-Session-Id` sessions (`204 No Content` or `404 Not Found`; `204` for stateless Streamable HTTP).
  - `GET /mcp/<module_id>` — Returns `405 Method Not Allowed` (`Allow: POST, DELETE`) directing SSE clients to `GET /mcp/<module_id>/sse`.
- **Legacy SSE**: `GET /mcp/<module_id>/sse` emits `event: endpoint\ndata: /mcp/<module_id>?sessionId=<uuid>` paired with `POST /mcp/<module_id>/messages?sessionId=<uuid>`.
- **Headerless Web-Client Path-Token Auth**: `POST /mcp/<module_id>/t/<token>` and `GET /mcp/<module_id>/t/<token>/sse` (redacted in access logs as `/t/[MASKED]`).
- **Built-in Namespace Aliases**: `/omniroute/mcp`, `/muse-ai/mcp`, `/jev/mcp`, plus `/mcp/core` for `gateway_*` admin tools.
- **Direct Standalone Module MCP**: `POST /custom/<namespace>/mcp` (implemented natively across all 8 modules in `gateway-modules`, including `colab-cron v1.17.8+` and `facebook-suite v1.3.3+`).
- **Local CLI `stdio`**: `toolcase-gateway --mcp --module <module_id>` (or `--mcp=<module_id>`).

### 7.2 Defense-in-Depth Isolation & Security Invariants

1. **Zero-Leakage Scope Firewall**: `/mcp/<module_id>` advertises and executes **only** `<module_id>`'s unprefixed tools and `gateway://modules/<module_id>` resource (`serverInfo.name = "toolcase-gateway/<module_id>"`). Calling `gateway_*` admin tools or another module's tools/resources fails closed with JSON-RPC `-32602`.
2. **Cross-Scope SSE Session Binding**: Every SSE `sessionId` records its originating `McpScope`. Reusing a `/mcp/proxy-guard/sse` session on `/mcp/muse-ai/messages` or global `/mcp/messages` returns `HTTP 403 Forbidden`.
3. **Constant-Time Scoped Module Keys (`GW_MCP_MODULE_KEYS` / `GW_MCP_KEY_<MODULE>`)**: Verified via fixed-iteration bitwise `constant_time_eq` (with folded length XOR). Module-scoped tokens fail closed with `403 Forbidden` outside their assigned module—even if global `GW_API_KEY` is unset.
4. **Reverse-Proxy-Aware Loopback Trust (`GW_TRUST_LOOPBACK=true`, `v0.18.1+`)**: Direct loopback processes (`127.0.0.1` / `::1`) without forwarding headers (`Cf-Connecting-Ip`, `Cf-Ray`, `X-Forwarded-For`, `Forwarded`) are permitted locally when `GW_TRUST_LOOPBACK=true`, while all tunnel/external traffic enforces API keys.
5. **DNS-Rebinding `Origin` & Header Validation**: Browser `Origin` headers must match loopback or `GW_MCP_ALLOWED_ORIGINS` (`403` otherwise); invalid `MCP-Protocol-Version` headers return `400`; all responses carry `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`, and all tool arguments block recursive NUL bytes (`\0`) with `-32602`.
