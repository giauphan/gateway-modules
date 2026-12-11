#!/bin/sh
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REL="$SCRIPT_DIR/target/release/gemini-web-module"
PRE="$SCRIPT_DIR/gemini-web-module"
HOST_OS="$(uname -s 2>/dev/null || echo unknown)"
HOST_ARCH="$(uname -m 2>/dev/null || echo unknown)"

is_arm64() {
    [ "$HOST_OS" = "Linux" ] && { [ "$HOST_ARCH" = "aarch64" ] || [ "$HOST_ARCH" = "arm64" ]; }
}

if [ -f "$REL" ] && [ ! -x "$REL" ]; then
    chmod +x "$REL" 2>/dev/null
fi

if [ -x "$REL" ]; then
    if [ ! -e "$PRE" ] || [ "$REL" -nt "$PRE" ] || ! is_arm64; then
        exec "$REL" "$@"
    fi
fi

if [ -f "$PRE" ] && [ ! -x "$PRE" ]; then
    chmod +x "$PRE" 2>/dev/null
fi

if [ -x "$PRE" ] && is_arm64; then
    exec "$PRE" "$@"
fi

if command -v cargo >/dev/null 2>&1; then
    exec cargo run --release --manifest-path "$SCRIPT_DIR/Cargo.toml" -- "$@"
fi

echo '{"status": 500, "body": "{\"error\": \"gemini-web-module native Rust binary not found and cargo is not installed\"}"}'
exit 1
