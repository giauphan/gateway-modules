# `email-multi-domain` (`v0.2.1`) — Native Rust Multi-Domain Catch-All Email & OTP Server

Self-contained Native Rust module for [Toolcase Gateway](../../README.md) (`stdio-stream` + isolated MCP control plane `/mcp/email-multi-domain`) and standalone VPS inbound ESMTP (`port 25` + Opportunistic `STARTTLS`) catch-all email reception.

## Key Capabilities

- **Native Safe-Rust Inbound Catch-All ESMTP (`STARTTLS`)**: Accepts `*@<domain>` across unlimited domains pointed via DNS `MX` to the server IP, with `rustls` `STARTTLS` (auto-generating a 10-year self-signed certificate under `.state/tls/` when custom PEM paths are omitted), RFC 5321 dot-unstuffing, and `25 MiB` message size enforcement.
- **1-Click `DNS Config`, `Test Domain` Self-Diagnostics & Live `↻ Refresh` / Auto-Sync (`v0.2.1`)**: Interactive per-domain DNS Records view (supporting both **1-Record Shared MX** `MX @ -> 10 mail.<primary-domain>.` for secondary domains and full **Dedicated `A + MX + SPF`** records with 1-click Copy buttons), pure Safe-Rust RFC 1035 UDP DNS (`MX`/`A`) verification and live loopback ESMTP/MIME OTP roundtrip probing (`POST /domains/test` & MCP `test_domain`), cache-busted `no-store` `↻ Refresh` with live `/health` + `/domains` + `/mail` sync status, and optional 10s live auto-refresh.
- **Dual-Channel Webhook Bridge (`POST /inbound`)**: Accepts ForwardEmail.net JSON, Cloudflare Email Worker forwarded JSON, or raw `message/rfc822` MIME using a **write-only `INBOUND_KEY`** (which can never read `/otp` or `/mail`).
- **Pure-Rust MIME, OTP & Verification Link Extractor**: Decodes RFC 2047 UTF-8/Latin-1 encoded headers (`=?UTF-8?B?...?=`, `=?UTF-8?Q?...?=`), nested `multipart/*`, `base64`, and `quoted-printable` bodies, automatically extracting 4–8 digit OTP codes (`G-123456`, `123-456`, Vietnamese/English OTP keywords, ignoring copyright years) and verification links.
- **`SQLite` WAL (`gateway.db`) + Zero-Latency Long-Polling (`?wait=25`)**: Stores messages in `mod_email_multi_domain__email` and managed domains in `mod_email_multi_domain__domain` with `BEGIN IMMEDIATE` atomic `consume=1` OTP claiming and `< 1ms` `Condvar` wakeup.
- **11 Isolated MCP Tools**: `generate_email`, `wait_for_otp`, `list_emails`, `get_email`, `delete_emails`, `ingest_inbound_email`, `add_domains`, `list_domains`, `remove_domain`, `test_domain`, and `get_server_status`.

## DNS MX Setup (Direct to VPS Port 25)

### Primary Mail Host (`example.com`)
```text
Type: A   | Name: mail | Value: <YOUR_SERVER_IPV4>
Type: MX  | Name: @    | Priority: 10 | Value: mail.example.com.
```

### Any Additional Secondary Domain (`extra-domain.org`) — 1-Record Shared MX
```text
Type: MX  | Name: @    | Priority: 10 | Value: mail.example.com.
```

To allow binding privileged TCP port `25` as non-root `ubuntu`:

```bash
sudo systemctl disable --now postfix exim4 2>/dev/null || true
sudo setcap 'cap_net_bind_service=+ep' /home/ubuntu/gateway-modules/modules/email-multi-domain/email-multi-domain
```

### Standalone Daemon Mode

```bash
EMAIL_MULTI_DOMAIN_API_KEY="your-admin-secret" \
EMAIL_MULTI_DOMAIN_INBOUND_KEY="your-write-only-webhook-token" \
EMAIL_MULTI_DOMAIN_DOMAINS="genrostore.com,nghiengacha247.com" \
./modules/email-multi-domain/email-multi-domain --serve --smtp-port 25 --http-port 8085
```

## REST API Reference (100% Compatible with Cloudflare Mail Hub)

Mounted at `/custom/email-multi-domain` inside Toolcase Gateway (or `/` on Direct HTTP `--http-port`):

- `GET /health` — Live ESMTP listener, `STARTTLS`, domain count, and unread count.
- `GET /new?domain=genrostore.com&prefix=muse` — Generate a random catch-all address.
- `GET /otp?to=user@genrostore.com&wait=25&consume=1` — Long-poll and atomically consume the latest OTP & `verify_link` (`format=json|text|link`).
- `GET /mail?to=user@genrostore.com` (or `?domain=...`, `?id=...`, `?all=1`) — List or inspect full messages.
- `DELETE /mail?id=...` (or `?to=...`, `?domain=...`, `?expired=1`) — Purge messages.
- `POST /inbound?token=<INBOUND_KEY>` — Write-only webhook receiver (JSON or raw RFC 5322 MIME).
- `GET /domains` (`?enabled=1` or `?enabled_only=1`), `POST /domains`, `DELETE /domains?domain=...` — Manage multi-domain pool and view generated DNS `A` + `MX` records.
- `POST /domains/test` (`{"domain":"example.com","cleanup":true}`) — Verify public DNS `MX`/`A` records and run a live loopback ESMTP/MIME OTP roundtrip test.
- `GET /ui` — Zero-CDN embedded web dashboard with clickable **DNS Config**, **Test Domain** diagnostics, cache-busted **↻ Refresh**, and optional 10s auto-refresh.
