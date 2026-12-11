#!/bin/sh
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PRE_BIN="$SCRIPT_DIR/proxy-guard"
if [ -f "$SCRIPT_DIR/target/release/proxy-guard" ]; then
    REL_BIN="$SCRIPT_DIR/target/release/proxy-guard"
elif [ -n "${CARGO_TARGET_DIR:-}" ] && [ -f "$CARGO_TARGET_DIR/release/proxy-guard" ]; then
    REL_BIN="$CARGO_TARGET_DIR/release/proxy-guard"
else
    REL_BIN="$SCRIPT_DIR/target/release/proxy-guard"
fi

if [ -f "$PRE_BIN" ] && [ ! -x "$PRE_BIN" ]; then
    chmod +x "$PRE_BIN" 2>/dev/null
fi
if [ -f "$REL_BIN" ] && [ ! -x "$REL_BIN" ]; then
    chmod +x "$REL_BIN" 2>/dev/null
fi

HOST_OS="$(uname -s 2>/dev/null || echo unknown)"
HOST_ARCH="$(uname -m 2>/dev/null || echo unknown)"
PRE_ARCH_OK=0
if [ "$HOST_OS" = "Linux" ]; then
    case "$HOST_ARCH" in
        aarch64|arm64) PRE_ARCH_OK=1 ;;
    esac
fi

# 1. Prefer target/release binary when newer than precompiled binary or on non-ARM64 hosts
if [ -x "$REL_BIN" ]; then
    if [ "$PRE_ARCH_OK" -eq 0 ] || [ ! -x "$PRE_BIN" ] || [ -n "$(find "$REL_BIN" -prune -newer "$PRE_BIN" 2>/dev/null)" ]; then
        exec "$REL_BIN" "$@"
    fi
fi

# 2. Execute precompiled standalone ARM64 binary on matching host architecture (or if binary executes natively)
if [ -x "$PRE_BIN" ]; then
    if [ "$PRE_ARCH_OK" -eq 1 ] || "$PRE_BIN" --version >/dev/null 2>&1; then
        exec "$PRE_BIN" "$@"
    fi
fi

# 3. Fallback to target/release binary if available
if [ -x "$REL_BIN" ]; then
    exec "$REL_BIN" "$@"
fi

# 4. Build and execute via cargo if available
if command -v cargo >/dev/null 2>&1; then
    exec cargo run --release --manifest-path "$SCRIPT_DIR/Cargo.toml" -- "$@"
fi

echo '{"status": 500, "body": "{\"error\": \"Proxy Guard native Rust binary (proxy-guard) not found and cargo is not installed\"}"}'
exit 1
