#!/bin/sh
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
HOST_OS="$(uname -s 2>/dev/null || echo unknown)"
HOST_ARCH="$(uname -m 2>/dev/null || echo unknown)"
if [ -f "$SCRIPT_DIR/target/release/colab-cron" ]; then
    RELEASE_BIN="$SCRIPT_DIR/target/release/colab-cron"
elif [ -n "${CARGO_TARGET_DIR:-}" ] && [ -f "$CARGO_TARGET_DIR/release/colab-cron" ]; then
    RELEASE_BIN="$CARGO_TARGET_DIR/release/colab-cron"
else
    RELEASE_BIN="$SCRIPT_DIR/target/release/colab-cron"
fi
PREBUILT_BIN="$SCRIPT_DIR/colab-cron"

IS_LINUX_ARM64=0
if [ "$HOST_OS" = "Linux" ]; then
    case "$HOST_ARCH" in
        aarch64|arm64) IS_LINUX_ARM64=1 ;;
    esac
fi

if [ -f "$RELEASE_BIN" ] && [ ! -x "$RELEASE_BIN" ]; then
    chmod +x "$RELEASE_BIN" 2>/dev/null
fi
if [ -f "$PREBUILT_BIN" ] && [ ! -x "$PREBUILT_BIN" ]; then
    chmod +x "$PREBUILT_BIN" 2>/dev/null
fi

if [ -x "$RELEASE_BIN" ]; then
    if [ "$IS_LINUX_ARM64" -ne 1 ] || [ ! -x "$PREBUILT_BIN" ] || [ -n "$(find "$RELEASE_BIN" -prune -newer "$PREBUILT_BIN" 2>/dev/null)" ]; then
        exec "$RELEASE_BIN" "$@"
    fi
fi

if [ "$IS_LINUX_ARM64" -eq 1 ] && [ -x "$PREBUILT_BIN" ]; then
    exec "$PREBUILT_BIN" "$@"
fi

if [ -x "$RELEASE_BIN" ]; then
    exec "$RELEASE_BIN" "$@"
fi

if command -v cargo >/dev/null 2>&1; then
    exec cargo run --release --locked --manifest-path "$SCRIPT_DIR/Cargo.toml" -- "$@"
fi

printf '%s\n' '{"status": 500, "body": "{\"error\": \"Colab Cron native Rust binary (colab-cron) not found for architecture and cargo is not installed\"}"}'
exit 1