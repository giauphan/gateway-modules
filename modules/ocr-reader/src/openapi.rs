//! Self-contained `OpenAPI` 3.1.0 specification and lightweight HTML API docs for `ocr-reader`.

use serde_json::{json, Value};
use std::fmt::Write as _;

const ENDPOINTS: &[(&str, &str, &str)] = &[
    (
        "GET",
        "/health",
        "Health, version, Tesseract languages, Vision status",
    ),
    (
        "GET",
        "/engines",
        "Supported modes, presets, formats, and safety limits",
    ),
    (
        "GET",
        "/docs",
        "HTML API docs (?format=json for JSON catalog)",
    ),
    ("GET", "/openapi.json", "OpenAPI 3.1.0 specification"),
    ("GET", "/config", "Read runtime config (secrets redacted)"),
    ("POST", "/config", "Hot-update runtime config"),
    (
        "POST",
        "/ocr",
        "OCR from JSON base64/URL, raw image/*, or multipart/form-data",
    ),
    ("POST", "/ocr/number", "Shortcut forcing mode=number"),
    (
        "POST",
        "/ocr/code",
        "Shortcut forcing mode=code (OTP/captcha)",
    ),
    ("POST", "/ocr/batch", "Batch OCR over multiple images"),
    ("POST", "/mcp", "Streamable HTTP JSON-RPC 2.0 MCP endpoint"),
    ("POST", "/tools/call", "MCP tool execution adapter"),
];

/// Returns the `OpenAPI` 3.1.0 JSON specification derived from `CARGO_PKG_VERSION`.
#[must_use]
pub fn build_openapi_spec() -> Value {
    let mut paths = serde_json::Map::with_capacity(ENDPOINTS.len());
    for &(method, path, summary) in ENDPOINTS {
        let m = method.to_ascii_lowercase();
        let entry = paths
            .entry(path.to_string())
            .or_insert_with(|| Value::Object(serde_json::Map::new()));
        if let Some(obj) = entry.as_object_mut() {
            let mut op = serde_json::Map::new();
            op.insert("summary".to_string(), Value::String(summary.to_string()));
            if matches!(path, "/ocr" | "/ocr/number" | "/ocr/code") && m == "post" {
                op.insert(
                    "requestBody".to_string(),
                    json!({
                        "required": true,
                        "content": {
                            "application/json": { "schema": { "$ref": "#/components/schemas/OcrJsonRequest" } },
                            "image/*": { "schema": { "type": "string", "format": "binary" } },
                            "multipart/form-data": { "schema": { "type": "object", "properties": { "image": { "type": "string", "format": "binary" } } } }
                        }
                    }),
                );
            }
            op.insert(
                "responses".to_string(),
                json!({ "200": { "description": "OK" } }),
            );
            obj.insert(m, Value::Object(op));
        }
    }

    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "ocr-reader API",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "Native Rust OCR module (Tesseract + pure-Rust preprocessing + optional Vision LLM fallback)."
        },
        "servers": [
            { "url": "/custom/ocr-reader", "description": "Toolcase Gateway namespace" },
            { "url": "/", "description": "Standalone HTTP/1.1 server (--serve)" }
        ],
        "paths": Value::Object(paths),
        "components": {
            "schemas": {
                "OcrJsonRequest": {
                    "type": "object",
                    "properties": {
                        "image_base64": { "type": "string" },
                        "image_url": { "type": "string" },
                        "mode": { "type": "string", "enum": ["auto", "number", "alphanumeric", "code", "text", "structured"] },
                        "engine": { "type": "string", "enum": ["auto", "tesseract", "vision"] },
                        "lang": { "type": "string", "example": "eng+vie" },
                        "psm": { "type": "integer", "minimum": 0, "maximum": 13 },
                        "whitelist": { "type": "string" },
                        "allow_decimal": { "type": "boolean" },
                        "preprocess": { "type": "string", "enum": ["auto", "none", "document", "captcha", "digits", "invert"] },
                        "min_confidence": { "type": "number", "minimum": 0, "maximum": 100 },
                        "include_words": { "type": "boolean" },
                        "multi_pass": { "type": "boolean" }
                    }
                }
            }
        }
    })
}

/// Returns a structured JSON endpoint catalog for `GET /docs?format=json`.
#[must_use]
pub fn build_docs_catalog() -> Value {
    let endpoints: Vec<Value> = ENDPOINTS
        .iter()
        .map(|&(method, path, summary)| {
            json!({ "method": method, "path": path, "summary": summary })
        })
        .collect();
    json!({
        "ok": true,
        "module": "ocr-reader",
        "version": env!("CARGO_PKG_VERSION"),
        "openapi_url": "openapi.json",
        "reference_doc": "docs/OCR_READER_API_PAYLOAD_REFERENCE.md",
        "endpoints": endpoints
    })
}

/// Renders a zero-CDN, self-contained HTML documentation page for `GET /docs`.
#[must_use]
pub fn render_docs_html() -> String {
    let ver = env!("CARGO_PKG_VERSION");
    let mut rows = String::with_capacity(ENDPOINTS.len() * 96);
    for &(method, path, summary) in ENDPOINTS {
        let cls = if method == "GET" { "get" } else { "post" };
        let _ = writeln!(
            rows,
            "<tr><td><span class=\"badge {cls}\">{method}</span></td><td><code>{path}</code></td><td>{summary}</td></tr>"
        );
    }

    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<title>ocr-reader v{ver} API Docs</title>\
<style>\
body{{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;max-width:960px;margin:2rem auto;padding:0 1rem;line-height:1.5}}\
code,pre{{background:#1e293b;border-radius:6px;font-family:ui-monospace,monospace}}\
code{{padding:.15rem .35rem;color:#38bdf8}}pre{{padding:.9rem;overflow-x:auto;border:1px solid #334155}}\
table{{width:100%;border-collapse:collapse;margin:1rem 0}}th,td{{border:1px solid #334155;padding:.5rem .7rem;text-align:left}}th{{background:#1e293b}}\
.badge{{display:inline-block;padding:.1rem .45rem;border-radius:4px;font-weight:600;font-size:.8rem}}.get{{background:#065f46;color:#6ee7b7}}.post{{background:#1e40af;color:#93c5fd}}\
a{{color:#38bdf8}}</style></head><body>\
<h1>ocr-reader API <small>v{ver}</small></h1>\
<p>OpenAPI: <a href=\"openapi.json\">openapi.json</a> | JSON catalog: <a href=\"docs?format=json\">docs?format=json</a></p>\
<table><tr><th>Method</th><th>Path</th><th>Description</th></tr>\n{rows}</table>\
<pre>curl -sS -X POST \"http://127.0.0.1:8790/ocr/number\" -H \"Content-Type: image/png\" --data-binary @captcha.png\n\
curl -sS -X POST \"http://127.0.0.1:8790/ocr/code\" -F \"image=@otp.png\" -F \"multi_pass=true\"</pre>\
</body></html>"
    )
}
