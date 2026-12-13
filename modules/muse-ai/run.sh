#!/bin/sh
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
if [ -f "$SCRIPT_DIR/target/release/muse-ai" ]; then
    REL="$SCRIPT_DIR/target/release/muse-ai"
elif [ -n "${CARGO_TARGET_DIR:-}" ] && [ -f "$CARGO_TARGET_DIR/release/muse-ai" ]; then
    REL="$CARGO_TARGET_DIR/release/muse-ai"
else
    REL="$SCRIPT_DIR/target/release/muse-ai"
fi
PRE="$SCRIPT_DIR/muse-ai"

if [ -f "$REL" ] && [ ! -x "$REL" ]; then
    chmod +x "$REL" 2>/dev/null
fi

if [ -f "$PRE" ] && [ ! -x "$PRE" ]; then
    chmod +x "$PRE" 2>/dev/null
fi

if [ -x "$REL" ] && "$REL" --version >/dev/null 2>&1; then
    if [ ! -x "$PRE" ] || [ -n "$(find "$REL" -prune -newer "$PRE" 2>/dev/null)" ]; then
        exec "$REL" "$@"
    fi
fi

if [ -x "$PRE" ] && "$PRE" --version >/dev/null 2>&1; then
    exec "$PRE" "$@"
fi

if [ -x "$REL" ] && "$REL" --version >/dev/null 2>&1; then
    exec "$REL" "$@"
fi

if command -v cargo >/dev/null 2>&1; then
    exec cargo run --release --locked --manifest-path "$SCRIPT_DIR/Cargo.toml" -- "$@"
fi

printf '%s\n' '{"status": 500, "body": "{\"error\": \"muse-ai native Rust binary not found for host architecture and cargo is not installed\"}"}'
exit 1
