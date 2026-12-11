#!/bin/sh
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
HOST_ARCH="$(uname -m 2>/dev/null || echo unknown)"
RELEASE_BIN="$SCRIPT_DIR/target/release/colab-cron"
PREBUILT_BIN="$SCRIPT_DIR/colab-cron"

if [ -f "$RELEASE_BIN" ] && [ ! -x "$RELEASE_BIN" ]; then
    chmod +x "$RELEASE_BIN" 2>/dev/null
fi

if [ -x "$RELEASE_BIN" ]; then
    case "$HOST_ARCH" in
        aarch64|arm64)
            if [ ! -f "$PREBUILT_BIN" ] || [ "$RELEASE_BIN" -nt "$PREBUILT_BIN" ]; then
                exec "$RELEASE_BIN" "$@"
            fi
            ;;
        *)
            exec "$RELEASE_BIN" "$@"
            ;;
    esac
fi

case "$HOST_ARCH" in
    aarch64|arm64)
        if [ -f "$PREBUILT_BIN" ] && [ ! -x "$PREBUILT_BIN" ]; then
            chmod +x "$PREBUILT_BIN" 2>/dev/null
        fi
        if [ -x "$PREBUILT_BIN" ]; then
            exec "$PREBUILT_BIN" "$@"
        fi
        ;;
    *)
        ;;
esac

if [ -x "$RELEASE_BIN" ]; then
    exec "$RELEASE_BIN" "$@"
fi

if command -v cargo >/dev/null 2>&1; then
    exec cargo run --release --locked --manifest-path "$SCRIPT_DIR/Cargo.toml" -- "$@"
fi

echo '{"status": 500, "body": "{\"error\": \"Colab Cron native Rust binary (colab-cron) not found for architecture and cargo is not installed\"}"}' >&2
exit 1
