# `ocr-reader` — Native Rust OCR Image Reader Module

Native Rust Toolcase Gateway module (`stdio-stream` REST + optional direct HTTP/1.1 + MCP tools) for reading digits, OTP/verification codes, captchas, general text, and structured bounding boxes from images.

## Features

- **All OCR modes**: `auto`, `number`, `alphanumeric`, `code`, `text`, `structured`.
- **Pure-Rust preprocessing** (`image` crate): crop, grayscale, dark-background auto-invert, upscale, contrast stretch, 3×3 median denoise, Otsu binarization, white border padding, optional `multi_pass`.
- **Primary engine**: local `tesseract` CLI (`stdin -> stdout` TSV, zero temp files on disk, bounded concurrency, hard timeout).
- **Optional Vision LLM fallback**: OpenAI-compatible `/v1/chat/completions` adapter triggered when enabled and confidence is below `default_min_confidence` (or `engine: "vision"`).
- **Flexible inputs**: JSON (`image_base64` / data URI / `image_url`), raw binary `image/*`, and `multipart/form-data`.
- **SSRF & safety guards**: magic-byte verification (PNG, JPEG, GIF, WebP, BMP, TIFF), byte & pixel bomb ceilings, private/loopback/link-local/metadata IP blocking with DNS and redirect re-validation.

Full payload, error code, and client examples: [`docs/OCR_READER_API_PAYLOAD_REFERENCE.md`](../../docs/OCR_READER_API_PAYLOAD_REFERENCE.md).

## API Endpoints

Mounted by Toolcase Gateway at `/custom/ocr-reader/*` (or directly via `--serve --http-port 8790`):

- `GET /health` — version, Tesseract version, installed languages, Vision status
- `GET /engines` — engine details, modes, presets, safety limits
- `GET /docs` — self-contained HTML API docs (`?format=json` for JSON catalog)
- `GET /openapi.json` — OpenAPI 3.1.0 specification
- `GET /config` / `POST /config` — inspect/update runtime settings (secrets redacted)
- `POST /ocr` — full OCR (JSON, raw `image/*`, or `multipart/form-data`)
- `POST /ocr/number` — shortcut for numeric extraction (`value`, `numbers`, `raw_text`, `confidence`)
- `POST /ocr/code` — shortcut for OTP/alphanumeric codes (`code`, `candidates`, `raw_text`, `confidence`)
- `POST /ocr/batch` — batch OCR (up to `max_batch_size`, default 10)
- `POST /tools/call` — MCP tool execution (`read_image`, `read_number`, `get_status`)

## Quick Examples

```bash
# Run standalone HTTP server
./modules/ocr-reader/run.sh --serve --http-port 8790

# Read number from raw PNG file
curl -sS -X POST "http://127.0.0.1:8790/ocr/number" \
  -H "Content-Type: image/png" \
  --data-binary @captcha.png

# Multipart upload
curl -sS -X POST "http://127.0.0.1:8790/ocr/code" \
  -F "image=@otp.png" \
  -F "multi_pass=true"

# JSON base64
curl -sS -X POST "http://127.0.0.1:8790/ocr" \
  -H "Content-Type: application/json" \
  -d '{"image_base64":"data:image/png;base64,...","mode":"text","include_words":true}'
```
