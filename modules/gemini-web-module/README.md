# `gemini-web-module`

Native Rust Clean Architecture module for Toolcase Gateway providing:
- **SQLite `task` table persistence** (`mod_gemini_web_module__task`, registered in `module_tables` in `gateway.db`)
- **HAR Capture Ingestion** (`/har/import` and MCP `import_har_session`) for `gemini.google.com.har` (extracts `authuser`, `at` XSRF token, `bl` build label, `X-Goog-Api-Key`, cookies/`SAPISID`, `batchexecute` RPCs, and captured conversation turns)
- **Gemini Web Client** (`batchexecute` RPCs `MaZiqc` / `hNvQHb` + `processSession` WebChannel streaming)
- **OpenAI-compatible & Task REST Endpoints**:
  - `GET /health`
  - `GET /v1/models`
  - `POST /v1/chat/completions`
  - `GET|POST /tasks`, `POST /tasks/create`, `GET|POST /tasks/get`, `POST /tasks/update`, `POST /tasks/delete`, `POST /tasks/run`
  - `POST /har/import`
  - `GET|POST /conversations`, `GET|POST /conversations/get`
  - `GET|POST /config`
  - `GET /ui`
  - `POST /mcp`, `POST /tools/call`, `GET|POST /mcp/sse`
