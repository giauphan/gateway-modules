#!/bin/sh
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
[ -f "$SCRIPT_DIR/center-drive-storage" ] && chmod +x "$SCRIPT_DIR/center-drive-storage" 2>/dev/null
if [ -x "$SCRIPT_DIR/center-drive-storage" ]; then
  exec "$SCRIPT_DIR/center-drive-storage" "$@"
fi
exec cargo run --release --manifest-path "$SCRIPT_DIR/Cargo.toml" -- "$@"
