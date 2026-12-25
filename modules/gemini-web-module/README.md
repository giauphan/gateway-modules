# Gemini Web Module (`gemini-web-module` `v0.3.9`)

Native Rust Clean Architecture module for **Toolcase Gateway** (`mounted under /custom/gemini-web`) providing authenticated Google Gemini Web (`gemini.google.com`) session bootstrapping, persistent async prompt task queues, conversation inspection, OpenAI-compatible chat completions, and an isolated 11-tool MCP server.

---

## 1. Key Capabilities

- **1-Click HAR Session Bootstrap (`/har/import` & `import_har_session`)**: Extracts `authuser`, `at` XSRF tokens, `bl` build labels, `X-Goog-Api-Key`, `SAPISID` / session cookies, `batchexecute` RPC envelopes, and historical conversation turns from `gemini.google.com.har`.
- **Native Rust Gemini Web RPC & WebChannel Client**: Executes `batchexecute` RPCs (`MaZiqc`, `hNvQHb`) and `processSession` streaming behind OpenAI-compatible `/v1/models` and `/v1/chat/completions`.
- **SQLite Task Queue Persistence (`gateway.db`)**: Persists task state in `mod_gemini_web_module__task` (registered declaratively via `module.json` `database.tables`), supporting `create`, `list`, `get`, `update`, `delete`, and synchronous/on-demand `run`.
- **Embedded Zero-CDN Dashboard (`GET /custom/gemini-web/ui`)**: Manage session state, import HAR captures, inspect conversations, and trigger tasks without external JS/CSS dependencies.

---

## 2. Separate Isolated Per-Module MCP Server (`toolcase-gateway v0.17.0+` / `v0.18.1+`)

`gemini-web-module` (`v0.3.9`) exposes its own **isolated, zero-leakage MCP control plane** (`serverInfo.name = "toolcase-gateway/gemini-web-module"`) compliant with MCP specifications **`2024-11-05`**, **`2025-03-26`**, **`2025-06-18`**, and **`2025-11-25`** (JSON-RPC 2.0 single & batch requests, `202 Accepted` notifications, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`).

| Transport Mode | Endpoint / Command | Tool Naming & Isolation |
| :--- | :--- | :--- |
| **Isolated Streamable HTTP (Recommended)** | `POST /mcp/gemini-web-module` (`DELETE /mcp/gemini-web-module` -> `204`) | **Unprefixed** tools; zero `gateway_*` admin or sibling module leakage |
| **Isolated Legacy SSE** | `GET /mcp/gemini-web-module/sse` + `POST /mcp/gemini-web-module/messages?sessionId=<uuid>` | **Unprefixed**; SSE `sessionId` bound strictly to `gemini-web-module` (`403` on cross-scope reuse) |
| **Headerless Web-Client Path-Token** | `POST /mcp/gemini-web-module/t/<TOKEN>` and `GET /mcp/gemini-web-module/t/<TOKEN>/sse` | **Unprefixed**; path token redacted as `/t/[MASKED]` in gateway access logs |
| **Direct Standalone Module MCP** | `POST /custom/gemini-web/mcp` | **Unprefixed**; handled directly by the `gemini-web-module` process |
| **Local IDE `stdio` CLI** | `toolcase-gateway --mcp --module gemini-web-module` | **Unprefixed** JSON-RPC 2.0 over `stdin`/`stdout` |
| **Global Aggregated Gateway MCP** | `POST /mcp` and `GET /mcp/sse` | **Prefixed** as `gemini-web-module__<tool_name>` alongside other enabled modules |

### Scoped Authentication & Security Controls

- **Least-Privilege Module Token**: Issue a token restricted exclusively to `gemini-web-module` via `GW_MCP_KEY_GEMINI_WEB_MODULE=<secret>` or `GW_MCP_MODULE_KEYS="gemini-web-module:<secret>"`. Verified in fixed-iteration constant time; using this token on global `/mcp`, `/api/v1/*`, or another module returns **`HTTP 403 Forbidden`**.
- **Direct Loopback vs. Reverse-Proxy Enforcement (`GW_TRUST_LOOPBACK=true`)**: Direct `127.0.0.1` / `::1` callers without reverse-proxy headers (`Cf-Connecting-Ip`, `Cf-Ray`, `X-Forwarded-For`, `Forwarded`) are trusted locally when `GW_TRUST_LOOPBACK=true`, while external / Cloudflare Tunnel callers must authenticate via `Authorization: Bearer <TOKEN>`, `X-API-Key: <TOKEN>`, or `/mcp/gemini-web-module/t/<TOKEN>`.
- **DNS-Rebinding & Argument Guards**: Browser `Origin` headers must match loopback or `GW_MCP_ALLOWED_ORIGINS` (`403` otherwise), unsupported `MCP-Protocol-Version` headers return `400`, and all `tools/call` payloads enforce JSON Schema + recursive NUL-byte (`\0`) rejection (`-32602`).

```json
{
  "mcpServers": {
    "gemini-web-module": {
      "type": "streamable-http",
      "url": "https://gateway.genrostore.com/mcp/gemini-web-module",
      "headers": {
        "Authorization": "Bearer <GW_MCP_KEY_GEMINI_WEB_MODULE>"
      }
    }
  }
}
```

### Complete 11-Tool MCP Catalog

| Unprefixed Tool (`/mcp/gemini-web-module`) | Required Args | Key Optional Parameters | Description |
| :--- | :--- | :--- | :--- |
| `create_task` | `prompt` | `title`, `model`, `conversation_id`, `thread_mode`, `new_thread`, `authuser`, `run_immediately` | Create a new Gemini Web task in the module's SQLite 'task' table (mod_gemini_web_module__task). |
| `list_tasks` | *(none)* | `status`, `limit` | List tasks from the SQLite 'task' table with optional status filter and limit. |
| `get_task` | `id` | *(none)* | Retrieve a single task by ID from the SQLite 'task' table. |
| `update_task_status` | `id` | `status`, `title`, `prompt`, `model`, `result_text`, `conversation_id`, `response_id`, `error_message` | Update a task's status, title, prompt, model, result_text, conversation_id, response_id, or error_message. |
| `delete_task` | `id` | *(none)* | Delete a task by ID from the SQLite 'task' table. |
| `run_task` | `id` | *(none)* | Execute a pending/failed task by ID against Gemini Web and persist the result in the 'task' table. |
| `send_prompt` | `prompt` | `model`, `conversation_id`, `thread_mode`, `new_thread` | Send a prompt to Gemini Web (recording a task in the 'task' table) and return the response. |
| `import_har_session` | *(none)* | `har_path`, `har_content`, `seed_tasks` | Parse a Gemini Web .har capture (via har_path or raw har_content JSON), extract session tokens/conversations, and optionally seed tasks. |
| `bootstrap_session` | *(none)* | `input`, `authuser`, `verify_live` | 1-step setup: paste a raw Cookie header, Chrome DevTools Copy-as-cURL command, or Netscape cookies.txt (or omit input to test current session) to auto-fetch SNlM0e/build_label and verify login. |
| `list_conversations` | *(none)* | `limit` | Fetch recent Gemini Web conversations via BardChatUi batchexecute (MaZiqc). |
| `get_conversation` | `conversation_id` | `limit` | Fetch turns for a Gemini Web conversation ID via BardChatUi batchexecute (hNvQHb). |

---

## 3. HTTP REST Endpoints (`/custom/gemini-web/*`)

| Method & Path | Description |
| :--- | :--- |
| `GET /health` | Module health & version check (`v0.3.9`) |
| `GET /ui` | Embedded zero-CDN configuration, HAR upload, and task management UI |
| `GET, POST /config` | Read (masked) or update Gemini Web session configuration |
| `POST /har/import` | Parse `gemini.google.com.har` and persist active session tokens |
| `GET /v1/models` & `POST /v1/chat/completions` | OpenAI-compatible model listing and chat completion interface |
| `GET, POST /tasks` & `POST /tasks/create` | List tasks or enqueue a new Gemini Web task |
| `GET, POST /tasks/get`, `POST /tasks/update`, `POST /tasks/delete`, `POST /tasks/run` | Inspect, mutate, remove, or execute a stored task |
| `GET, POST /conversations` & `GET, POST /conversations/get` | List or read Gemini Web conversation threads |
| `POST /mcp`, `POST /tools/call`, `GET, POST /mcp/sse` | Direct standalone Streamable HTTP & SSE MCP endpoints |

---

## 4. Build & Verification

```bash
cd modules/gemini-web-module
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked
```
