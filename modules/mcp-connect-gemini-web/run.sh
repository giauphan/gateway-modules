#!/bin/sh
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
if [ -f "$SCRIPT_DIR/target/release/mcp-connect-gemini-web" ]; then
    REL="$SCRIPT_DIR/target/release/mcp-connect-gemini-web"
elif [ -n "${CARGO_TARGET_DIR:-}" ] && [ -f "$CARGO_TARGET_DIR/release/mcp-connect-gemini-web" ]; then
    REL="$CARGO_TARGET_DIR/release/mcp-connect-gemini-web"
else
    REL="$SCRIPT_DIR/target/release/mcp-connect-gemini-web"
fi
PRE="$SCRIPT_DIR/mcp-connect-gemini-web"
HOST_OS="$(uname -s 2>/dev/null || echo unknown)"
HOST_ARCH="$(uname -m 2>/dev/null || echo unknown)"

IS_LINUX_ARM64=0
if [ "$HOST_OS" = "Linux" ]; then
    case "$HOST_ARCH" in
        aarch64|arm64) IS_LINUX_ARM64=1 ;;
    esac
fi

if [ -f "$REL" ] && [ ! -x "$REL" ]; then
    chmod +x "$REL" 2>/dev/null
fi

if [ -f "$PRE" ] && [ ! -x "$PRE" ]; then
    chmod +x "$PRE" 2>/dev/null
fi

if [ -x "$REL" ]; then
    if [ "$IS_LINUX_ARM64" -ne 1 ] || [ ! -x "$PRE" ] || [ -n "$(find "$REL" -prune -newer "$PRE" 2>/dev/null)" ]; then
        exec "$REL" "$@"
    fi
fi

if [ "$IS_LINUX_ARM64" -eq 1 ] && [ -x "$PRE" ]; then
    exec "$PRE" "$@"
fi

if [ -x "$REL" ]; then
    exec "$REL" "$@"
fi

if command -v cargo >/dev/null 2>&1; then
    exec cargo run --release --locked --manifest-path "$SCRIPT_DIR/Cargo.toml" -- "$@"
fi

printf '%s\n' '{"status": 500, "body": "{\"error\": \"mcp-connect-gemini-web native Rust binary not found and cargo is not installed\"}"}'
exit 1
