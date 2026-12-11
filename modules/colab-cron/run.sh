#!/bin/sh
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

if [ -f "$SCRIPT_DIR/colab-cron" ] && [ ! -x "$SCRIPT_DIR/colab-cron" ]; then
    chmod +x "$SCRIPT_DIR/colab-cron" 2>/dev/null
fi

if [ -x "$SCRIPT_DIR/colab-cron" ]; then
    exec "$SCRIPT_DIR/colab-cron" "$@"
fi

if [ -f "$SCRIPT_DIR/target/release/colab-cron" ] && [ ! -x "$SCRIPT_DIR/target/release/colab-cron" ]; then
    chmod +x "$SCRIPT_DIR/target/release/colab-cron" 2>/dev/null
fi

if [ -x "$SCRIPT_DIR/target/release/colab-cron" ]; then
    exec "$SCRIPT_DIR/target/release/colab-cron" "$@"
fi

if command -v cargo >/dev/null 2>&1; then
    exec cargo run --release --manifest-path "$SCRIPT_DIR/Cargo.toml" -- "$@"
fi

echo '{"status": 500, "body": "{\"error\": \"Colab Cron native Rust binary (colab-cron) not found and cargo is not installed\"}"}' >&2
exit 1
