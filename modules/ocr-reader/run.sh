#!/bin/sh
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
[ -f "$SCRIPT_DIR/ocr-reader" ] && chmod +x "$SCRIPT_DIR/ocr-reader" 2>/dev/null
if [ -x "$SCRIPT_DIR/ocr-reader" ]; then
  exec "$SCRIPT_DIR/ocr-reader" "$@"
fi
exec cargo run --release --manifest-path "$SCRIPT_DIR/Cargo.toml" -- "$@"
