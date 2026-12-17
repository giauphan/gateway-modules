# Daily News & Content Discovery Service Module (`daily-news` `v1.22.9`)

A high-performance standalone provider module for **Toolcase Gateway**, extracted from OpenMontage's daily news gathering, canonicalization, and tiered ranking pipeline.

The module is **100% Native Rust** with **zero Python dependencies**.

---

## Table of Contents

1. [Features & Capabilities](#1-features--capabilities)
2. [Clean Architecture & File Layout](#2-clean-architecture--file-layout)
3. [Running, Compiling & Testing](#3-running-compiling--testing)
4. [API Endpoints Reference](#4-api-endpoints-reference)
5. [Candidate Contract & 6-Beat Storyboard Evidence](#5-candidate-contract--6-beat-storyboard-evidence)
6. [Dual-Link Resolution Schema](#6-dual-link-resolution-schema)
7. [Deterministic 6-Axis Scoring Engine](#7-deterministic-6-axis-scoring-engine)
8. [Multi-Source Feeds & Redis Stream Ingestion](#8-multi-source-feeds--redis-stream-ingestion)
9. [Configuration Reference](#9-configuration-reference)
10. [Documentation Index](#10-documentation-index)

---

## 1. Features & Capabilities

- **100% Pure Native Rust**: Zero Python runtime, pip dependencies, or virtualenvs required.
- **Unified Query & Body Resolution**: Accepts parameters seamlessly via URL query strings (`?limit=15`, `?from_date=2026-11-01`, `?topics=agent_tool_use`) or JSON request bodies across all routes.
- **Multi-Source News Ingestion**: Ingests breaking stories from Hacker News Firebase API, Reddit (OAuth, public JSON, and Arctic Shift fallback), upstream [NewsNow](https://github.com/newsnext/newsnow) instances (`/api/s?id={source}`), and Redis Streams (`XREVRANGE`) / Lists (`LRANGE`).
- **SSRF Protection & URL Canonicalization**: Enforces strict URL sanitization, blocking private IPv4 ranges (CWE-918) and stripping tracking parameters (`utm_*`, `fbclid`, `gclid`, `ref`, `source`).
- **Dual-Link Resolution**: Disambiguates between the content destination (`canonical_url`) and the community discussion thread (`discussion_url`).
- **6-Beat Storyboard Engineering Contract**: Provides typed domain fields (`hook`, `viewer_question`, `symptom`, `root_cause`, `remedy`, `evidence_excerpt`, `source_snapshot`, `snapshot_sha256`) that plug directly into OpenMontage automated video generation.
- **Deterministic Deduplication & Hashing**: Computes authoritative SHA-256 `title_hash` and `content_hash` signatures.
- **Explainable 6-Axis Scoring**: Computes objective scores across Freshness, Publisher Authority, Fact Density, Visual Potential, Audience Interest, and Feasibility.
- **Tiered Cascade Discovery**: Employs Tier 1 (Curated Queue) -> Tier 2 (Automated Breaking Feed) -> Tier 3 (Fail-Closed Safety).
- **Interactive Dark-Mode UI**: Built-in responsive HTML status dashboard mounted at `/ui` or `/custom/daily-news` with contextual XSS output-escaping and safe URL scheme sanitization.
- **Persistent Candidate Enrichment**: Stateful `/api/v1/enrich-candidate` workflow that grounds primary sources, checks anti-bot quality gates, validates claims & visual assets, and advances candidates toward `VIDEO_READY`.

---

## 2. Clean Architecture & File Layout

Organized strictly according to Clean Architecture and Domain-Driven Design (DDD). Every file remains strictly under the project line ceiling:

```text
modules/daily-news/
├── Cargo.toml          # Rust crate manifest (serde, ureq, sha2, uuid)
├── Cargo.lock          # Locked deterministic dependencies
├── daily-news          # Precompiled standalone ELF binary (stripped native)
├── run.sh              # Standalone executable launcher (auto-chmod + fallback)
├── module.json         # Toolcase Gateway manifest
├── config.example.json # Configuration template
├── README.md           # Master technical guide
├── docs/
│   ├── API_REFERENCE.md              # Complete API endpoints & JSON schemas
│   ├── VIDEO_PIPELINE_INTEGRATION.md # OpenMontage 6-beat storyboard contract
│   └── ARCHITECTURE.md               # Clean architecture & storage design
└── src/
    ├── domain.rs       # Domain Entities, StoryboardEvidence VO, ModuleConfig (+ domain/candidate_merge, html_text)
    ├── url.rs          # URL canonicalizer, tracking stripper, SHA-256 hasher, SSRF protection
    ├── date.rs         # Date parser, midnight boundaries, epoch calculation
    ├── ports.rs        # Outbound Port Traits (FeedFetcherPort, DiscussionFetcherPort, StoragePort)
    ├── discovery.rs    # Cascading discovery bounds validation, topic matching, fail-closed construction
    ├── scoring.rs      # Domain Service: Deterministic 6-axis scoring & ranker
    ├── service.rs      # Application Layer: Discovery, Consume, Config & Handoff/Integrity use cases (service/)
    ├── storage/        # Storage Adapters: File, In-Memory, SQLite, Reservation, Lock & Merge
    ├── fetcher.rs      # Network Adapter: Scoped parallel multi-source feed & NewsNow orchestrator
    ├── hn.rs           # Network Adapter: Parallel Live Hacker News Firebase API client & comment enrichment
    ├── reddit.rs       # Network Adapter: Reddit OAuth & Public JSON feed provider
    ├── arctic.rs       # Network Adapter: Zero-key Arctic Shift Reddit archive & search fallback
    ├── discussion.rs   # Network Adapter: Discussion thread & comment tree inspector
    ├── redis.rs        # Network Adapter: Native RESP Redis stream & list client
    ├── ui.rs           # Presenter Adapter: Responsive HTML dashboard presenter
    ├── handlers/       # Interface Adapters: HTTP admin, candidates, handoff & router
    ├── mcp.rs          # Model Context Protocol adapter & mcp_schema.rs tool schemas
    ├── lib.rs          # Library facade and module re-exports
    ├── rpc.rs          # Interface Adapter: JSON-RPC stdio protocol framing & request parsing
    ├── research_readiness/ # Domain Service: Truthful readiness evaluation, claim/media/provenance verification
    ├── source_capture.rs # Network Adapter: SSRF-guarded primary source capture & SHA-256 snapshot storage
    ├── content_quality.rs # Domain Service: Anti-bot challenge detection and substantive article quality gates
    ├── enrichment.rs   # Application Layer: Stateful candidate enrichment workflow & pipeline state transitions
    └── main.rs         # Frameworks & Drivers: stdio-stream JSON-RPC composition root & event loop
```

For complete architectural details, see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## 3. Running, Compiling & Testing

### Running Standalone
```bash
./run.sh
```
When Toolcase Gateway starts, `./run.sh` immediately executes the precompiled standalone native binary (`./daily-news`), falling back to `cargo run --release` only if the binary is absent.

### Compiling from Source
The shipped binary is built for `aarch64-unknown-linux-musl` so the gateway server needs no glibc
matching (`.cargo/config.toml` sets the `musl-gcc` linker). Requires `musl-tools` and the Rust
target (`rustup target add aarch64-unknown-linux-musl`).
```bash
cargo build --release --target aarch64-unknown-linux-musl
```
Places the statically linked binary in `target/aarch64-unknown-linux-musl/release/daily-news`
(3.8 MB, `not a dynamic executable`). Copy to the module root to update:
```bash
cp target/aarch64-unknown-linux-musl/release/daily-news ./daily-news && chmod +x ./daily-news
```
`./scripts/sync-version.sh <version>` performs this build and copy automatically.

### Running Test Suite
```bash
cargo test
```
Executes all 264 offline unit and integration tests (plus 2 ignored live-network tests) across discovery tiers, normalizers, URL canonicalizers, enrichment/readiness verification, Redis parsers, and storage lifecycle.

---

## 4. API Endpoints Reference

All endpoints are mounted under the Toolcase Gateway namespace prefix `/custom/daily-news/*`:

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/custom/daily-news/health` | Health check, module version, and active runtime engine (`rust-native`) |
| `GET` | `/custom/daily-news/models` | OpenAI-compatible model listing (`daily-news`) |
| `POST` | `/custom/daily-news/chat/completions` | Formatted daily news summary in chat completion format |
| `GET` | `/custom/daily-news/ui` or `/` | Interactive responsive HTML status dashboard |
| `POST` | `/custom/daily-news/api/v1/discover` | Tiered content discovery returning ranked candidates and top-level `count` |
| `GET` | `/custom/daily-news/api/v1/candidates` | Returns currently ranked and scored candidates |
| `POST` | `/custom/daily-news/api/v1/candidates` | Normalizes and scores custom injected raw items |
| `GET` | `/custom/daily-news/api/v1/feed` | Raw ingested feed items before scoring |
| `POST` | `/custom/daily-news/api/v1/discussion` | Structured comment tree & thread discussion inspection (Reddit / HN) |
| `POST` | `/custom/daily-news/api/v1/consume` | Marks candidates as consumed/processed to avoid re-serving |
| `GET` | `/custom/daily-news/api/v1/config` | Read active configuration |
| `POST` | `/custom/daily-news/api/v1/config` | Update configuration parameters dynamically |

For complete request/response schemas, query parameters, and error codes, see [docs/API_REFERENCE.md](docs/API_REFERENCE.md).

---

## 5. Candidate Contract & 6-Beat Storyboard Evidence

The candidate model contains first-class, typed domain fields representing the **6-Beat Engineering Storyboard** utilized by OpenMontage for vertical video generation:

```json
{
  "candidate_id": "cand_eb6f9d5de3c4d7e1",
  "canonical_url": "https://docs.anthropic.com/agent-tools",
  "discussion_url": "https://news.ycombinator.com/item?id=50334704",
  "title": "Model Context Protocol Tool Schema Update",
  "publisher": "Anthropic",
  "topic_family": "agent_tool_use",
  "hook": "Is your coding agent choking on 50 MCP tool definitions?",
  "viewer_question": "How do you scope tool schemas dynamically?",
  "symptom": "Agent context window overwhelmed by thousands of lines of unused tool schemas.",
  "root_cause": "Eager registration dumps all schemas into initial prompt.",
  "remedy": "Implement two-tier tool resolution and lazy schema loading.",
  "evidence_excerpt": "Tool schemas may now be dynamically requested via search.",
  "source_snapshot": "artifacts/mcp_spec.txt",
  "snapshot_sha256": "2bad0815c06b65dbe5d27759f1e92852a96473001e0daf2f98f32ced70444d72"
}
```

For full details on the video generation pipeline, see [docs/VIDEO_PIPELINE_INTEGRATION.md](docs/VIDEO_PIPELINE_INTEGRATION.md).

---

## 6. Dual-Link Resolution Schema

To support video generation descriptions and community engagement:
- **`canonical_url`**: The cleaned destination article or official documentation, stripped of tracking queries (`utm_*`, `fbclid`, `gclid`, `ref`).
- **`discussion_url`**: The community comment thread (e.g. Hacker News item), providing public sentiment and developer context.

---

## 7. Deterministic 6-Axis Scoring Engine

Candidates are ranked using a multi-factor formula:

$$\text{Score} = (W_F \times F) + (W_A \times A) + (W_D \times D) + (W_V \times V) + (W_I \times I) + (W_{\text{Fe}} \times \text{Fe})$$

| Axis | Weight | Calculation Criteria |
| :--- | :--- | :--- |
| **Freshness ($F$)** | 30% | $1.0$ for $<2\text{h}$, decays linearly to $0.5$ at $12\text{h}$, $0.2$ at $24\text{h}$, and $0.1$ at $>24\text{h}$. |
| **Publisher Authority ($A$)** | 20% | Tier-1 AI labs & newsrooms ($1.0$), HN/TechCrunch/Verge ($0.80$), known ($0.50$), unknown ($0.20$). |
| **Fact Density ($D$)** | 20% | Word count tiers (>400: $1.0$, >200: $0.8$, >50: $0.5$) with quotes ($+0.1$) & digits ($+0.1$) bonuses. |
| **Visual Potential ($V$)** | 15% | Base ($0.30$) + image/discussion ($+0.30$) + visual keywords (chart, graph, demo, release, prototype: $+0.20$ or $+0.40$). |
| **Audience Interest ($I$)** | 10% | Technical/AI taxonomy keywords ($0.10, 0.75, 1.0$) blended 70/30 with engagement metrics (upvotes + 2×comments). |
| **Feasibility ($\text{Fe}$)** | 5% | Reproducibility, open repository availability, and valid actionable contract ($1.0$). |

---

## 8. Multi-Source Feeds & Redis Stream Ingestion

The module ingests from four primary feed sources:
1. **Hacker News Firebase API**: Top AI stories and discussion threads.
2. **Reddit**: Native OAuth, public JSON, and zero-key Arctic Shift fallback client.
3. **Upstream NewsNow Instances ([newsnext/newsnow](https://github.com/newsnext/newsnow))**: Connects to upstream NewsNow services via `GET /api/s?id={source}` for hotlists across GitHub, Product Hunt, Hacker News, and other regional feeds.
4. **Redis Streams (`XREVRANGE`) & Lists (`LRANGE`)**: Real-time queue ingestion via native, non-panicking synchronous RESP client over `std::net::TcpStream`.

To enable Redis ingestion, configure in `config.json`:
```json
{
  "redis_enabled": true,
  "redis_url": "redis://127.0.0.1:6379/0",
  "redis_key": "news:incoming",
  "redis_type": "stream"
}
```

---

## 9. Configuration Reference

Dynamic configuration parameters stored in `config.json`:

```json
{
  "newsnow_url": "http://127.0.0.1:4444",
  "freshness_window_hours": 48.0,
  "max_age_days": 7,
  "require_latest_news": true,
  "default_sources": ["hackernews", "github", "producthunt"],
  "redis_enabled": false,
  "redis_url": "redis://localhost:6379/0",
  "redis_key": "news:incoming",
  "redis_type": "stream"
}
```

---

## 9.5 Separate Isolated Per-Module MCP Server (`toolcase-gateway v0.17.0+` / `v0.18.1+`)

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

### Complete 11-Tool MCP Catalog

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

---

## 10. Documentation Index

- [Complete API & Protocol Reference](docs/API_REFERENCE.md)
- [OpenMontage Video Generation Pipeline Integration](docs/VIDEO_PIPELINE_INTEGRATION.md)
- [Architecture & Technical Design](docs/ARCHITECTURE.md)
