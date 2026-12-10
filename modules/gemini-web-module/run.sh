#!/bin/sh
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

if [ -f "$SCRIPT_DIR/gemini-web-module" ] && [ ! -x "$SCRIPT_DIR/gemini-web-module" ]; then
    chmod +x "$SCRIPT_DIR/gemini-web-module" 2>/dev/null
fi

if [ -x "$SCRIPT_DIR/gemini-web-module" ]; then
    exec "$SCRIPT_DIR/gemini-web-module" "$@"
fi

if [ -f "$SCRIPT_DIR/target/release/gemini-web-module" ] && [ ! -x "$SCRIPT_DIR/target/release/gemini-web-module" ]; then
    chmod +x "$SCRIPT_DIR/target/release/gemini-web-module" 2>/dev/null
fi

if [ -x "$SCRIPT_DIR/target/release/gemini-web-module" ]; then
    exec "$SCRIPT_DIR/target/release/gemini-web-module" "$@"
fi

if command -v cargo >/dev/null 2>&1; then
    exec cargo run --release --manifest-path "$SCRIPT_DIR/Cargo.toml" -- "$@"
fi

echo '{"status": 500, "body": "{\"error\": \"gemini-web-module native Rust binary not found and cargo is not installed\"}"}' >&2
exit 1
