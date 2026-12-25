#!/bin/sh
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
[ -f "$SCRIPT_DIR/email-multi-domain" ] && chmod +x "$SCRIPT_DIR/email-multi-domain" 2>/dev/null
if [ -x "$SCRIPT_DIR/email-multi-domain" ]; then
  exec "$SCRIPT_DIR/email-multi-domain" "$@"
fi
exec cargo run --release --manifest-path "$SCRIPT_DIR/Cargo.toml" -- "$@"
