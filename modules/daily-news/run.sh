#!/bin/sh
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PRE="$SCRIPT_DIR/daily-news"
REL="$SCRIPT_DIR/target/release/daily-news"
HOST_OS="$(uname -s 2>/dev/null || echo unknown)"
HOST_ARCH="$(uname -m 2>/dev/null || echo unknown)"

IS_ARM64=0
if [ "$HOST_OS" = "Linux" ]; then
    case "$HOST_ARCH" in
        aarch64|arm64) IS_ARM64=1 ;;
    esac
fi

if [ -f "$REL" ] && [ ! -x "$REL" ]; then
    chmod +x "$REL" 2>/dev/null
fi

if [ -f "$PRE" ] && [ ! -x "$PRE" ]; then
    chmod +x "$PRE" 2>/dev/null
fi

# 1. Prefer target/release/daily-news when it exists and either the precompiled
#    binary does not exist, target/release is newer, or host is not Linux aarch64/arm64.
if [ -x "$REL" ]; then
    if [ ! -f "$PRE" ] || [ "$REL" -nt "$PRE" ] || [ "$IS_ARM64" -ne 1 ]; then
        exec "$REL" "$@"
    fi
fi

# 2. Only execute the precompiled Linux aarch64 binary on Linux aarch64/arm64 hosts.
if [ "$IS_ARM64" -eq 1 ] && [ -x "$PRE" ]; then
    exec "$PRE" "$@"
fi

# 3. Fall back to building and executing via cargo if available.
if command -v cargo >/dev/null 2>&1; then
    exec cargo run --release --manifest-path "$SCRIPT_DIR/Cargo.toml" -- "$@"
fi

echo '{"status": 500, "body": "{\"error\": \"Daily News native Rust binary (daily-news) not found for host architecture and cargo is not installed\"}"}'
exit 1
