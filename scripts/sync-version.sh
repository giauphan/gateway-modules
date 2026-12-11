#!/usr/bin/env bash
set -euo pipefail

# scripts/sync-version.sh
# Synchronizes module version across Cargo.toml, Cargo.lock, module.json,
# documentation, and (optionally) precompiled release binary.
#
# Usage:
#   ./scripts/sync-version.sh [--module <module-id>] [--skip-build] [--skip-readme] [new_version]

SCRIPT_SOURCE="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || realpath "${BASH_SOURCE[0]}" 2>/dev/null || echo "${BASH_SOURCE[0]}")"
ROOT_DIR="$(cd "$(dirname "$SCRIPT_SOURCE")/.." && pwd)"

MODULE_ID="daily-news"
SKIP_BUILD=0
SKIP_README=0
NEW_VERSION=""

usage() {
    cat <<'EOF'
Usage: sync-version.sh [options] [new_version]

Options:
  -m, --module <id>   Target module directory under modules/<id> (default: daily-news)
      --skip-build    Synchronize version metadata without rebuilding the release binary
      --skip-readme   Skip updating the root README.md version table
  -h, --help          Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -m|--module)
            if [[ $# -lt 2 || -z "${2:-}" ]]; then
                echo "Error: --module requires a <module-id> argument" >&2
                exit 1
            fi
            MODULE_ID="$2"
            shift 2
            ;;
        --module=*)
            MODULE_ID="${1#*=}"
            if [[ -z "$MODULE_ID" ]]; then
                echo "Error: --module requires a non-empty <module-id>" >&2
                exit 1
            fi
            shift
            ;;
        --skip-build)
            SKIP_BUILD=1
            shift
            ;;
        --skip-readme)
            SKIP_README=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        -*)
            echo "Error: Unknown option '$1'" >&2
            usage >&2
            exit 1
            ;;
        *)
            if [[ -n "$NEW_VERSION" ]]; then
                echo "Error: Unexpected extra argument '$1' (version already set to '$NEW_VERSION')" >&2
                exit 1
            fi
            NEW_VERSION="$1"
            shift
            ;;
    esac
done

if [[ -n "$NEW_VERSION" ]] && ! [[ "$NEW_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
    echo "Error: Invalid semantic version '$NEW_VERSION' (expected MAJOR.MINOR.PATCH)" >&2
    exit 1
fi

MODULE_DIR="$ROOT_DIR/modules/$MODULE_ID"
CARGO_TOML="$MODULE_DIR/Cargo.toml"

if [[ ! -f "$CARGO_TOML" ]]; then
    echo "Error: Cargo.toml not found at $CARGO_TOML" >&2
    exit 1
fi

PKG_NAME="$(grep -m 1 '^name = ' "$CARGO_TOML" | sed -E 's/name = "([^"]+)"/\1/')"
if [[ -z "$PKG_NAME" ]]; then
    PKG_NAME="$MODULE_ID"
fi

if [[ -n "$NEW_VERSION" ]]; then
    echo "==> Setting version to $NEW_VERSION in $CARGO_TOML"
    awk -v ver="$NEW_VERSION" '
        !updated && /^version = "[^"]+"/ {
            sub(/^version = "[^"]+"/, "version = \"" ver "\"")
            updated = 1
        }
        { print }
    ' "$CARGO_TOML" > "$CARGO_TOML.tmp" && mv "$CARGO_TOML.tmp" "$CARGO_TOML"
fi

VERSION="$(grep -m 1 '^version = ' "$CARGO_TOML" | sed -E 's/version = "([^"]+)"/\1/')"
if [[ -z "$VERSION" ]]; then
    echo "Error: Could not extract version from $CARGO_TOML" >&2
    exit 1
fi

echo "==> Synchronizing module '$MODULE_ID' version: $VERSION"

# 0. Keep Cargo.lock package entry synchronized so `--locked` builds succeed even with --skip-build
CARGO_LOCK="$MODULE_DIR/Cargo.lock"
if [[ -f "$CARGO_LOCK" ]]; then
    echo " -> Updating $CARGO_LOCK"
    awk -v pkg="$PKG_NAME" -v ver="$VERSION" '
        $0 == "name = \"" pkg "\"" { in_pkg = 1; print; next }
        in_pkg && /^version = "/ {
            print "version = \"" ver "\""
            in_pkg = 0
            next
        }
        /^\[/ { in_pkg = 0 }
        { print }
    ' "$CARGO_LOCK" > "$CARGO_LOCK.tmp" && mv "$CARGO_LOCK.tmp" "$CARGO_LOCK"
fi

# 1. Update module.json
MODULE_JSON="$MODULE_DIR/module.json"
if [[ -f "$MODULE_JSON" ]]; then
    echo " -> Updating $MODULE_JSON"
    awk -v ver="$VERSION" '
        !updated && /"version": "[^"]+"/ {
            sub(/"version": "[^"]+"/, "\"version\": \"" ver "\"")
            updated = 1
        }
        { print }
    ' "$MODULE_JSON" > "$MODULE_JSON.tmp" && mv "$MODULE_JSON.tmp" "$MODULE_JSON"
fi

# 2. Update docs/API_REFERENCE.md
API_REF="$MODULE_DIR/docs/API_REFERENCE.md"
if [[ -f "$API_REF" ]]; then
    echo " -> Updating $API_REF"
    sed -E \
        -e "s/(\(v)[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\))/\1$VERSION\3/g" \
        -e "s/(\"version\": \")[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\")/\1$VERSION\3/g" \
        -e "s/(\"adapter_version\": \")[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\")/\1$VERSION\3/g" \
        "$API_REF" > "$API_REF.tmp" && mv "$API_REF.tmp" "$API_REF"
fi

# 3. Update docs/MODULE_FLOW_AND_SPEC.md
SPEC_MD="$MODULE_DIR/docs/MODULE_FLOW_AND_SPEC.md"
if [[ -f "$SPEC_MD" ]]; then
    echo " -> Updating $SPEC_MD"
    sed -E "s/(\*\*Module Version\*\*: )[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?/\1$VERSION/g" \
        "$SPEC_MD" > "$SPEC_MD.tmp" && mv "$SPEC_MD.tmp" "$SPEC_MD"
fi

# 4. Update docs/flowchart.html
FLOW_HTML="$MODULE_DIR/docs/flowchart.html"
if [[ -f "$FLOW_HTML" ]]; then
    echo " -> Updating $FLOW_HTML"
    sed -E "s/(<span class=\"badge-version\">v)[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(<\/span>)/\1$VERSION\3/g" \
        "$FLOW_HTML" > "$FLOW_HTML.tmp" && mv "$FLOW_HTML.tmp" "$FLOW_HTML"
fi

# 5. Update root README.md table row for the target module unless --skip-readme is passed
ROOT_README="$ROOT_DIR/README.md"
if [[ "$SKIP_README" -eq 0 && -f "$ROOT_README" ]]; then
    echo " -> Updating $ROOT_README"
    ESCAPED_MOD="$(printf '%s' "$MODULE_ID" | sed -E 's/[][(){}.^$*+?|\\/]/\\&/g')"
    sed -E "s/(\|[[:space:]]*\*\*\`${ESCAPED_MOD}\`\*\*[^|]*\|[^|]*\|[[:space:]]*\`)[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\`[[:space:]]*\|)/\1$VERSION\3/" \
        "$ROOT_README" > "$ROOT_README.tmp" && mv "$ROOT_README.tmp" "$ROOT_README"
fi

if [[ "$SKIP_BUILD" -eq 1 ]]; then
    echo "==> Skipping binary rebuild (--skip-build)"
    echo "==> Successfully synchronized metadata for '$MODULE_ID' to version $VERSION!"
    exit 0
fi

detect_build_target() {
    if [[ -n "${MODULE_BUILD_TARGET:-}" ]]; then
        printf '%s' "$MODULE_BUILD_TARGET"
        return 0
    fi
    if [[ -n "${DAILY_NEWS_BUILD_TARGET:-}" ]]; then
        printf '%s' "$DAILY_NEWS_BUILD_TARGET"
        return 0
    fi

    local host_os host_arch
    host_os="$(uname -s 2>/dev/null || echo unknown)"
    host_arch="$(uname -m 2>/dev/null || echo unknown)"
    local desired="aarch64-unknown-linux-musl"

    case "$host_arch" in
        aarch64|arm64)
            if [[ "$host_os" == "Linux" ]] && command -v rustup >/dev/null 2>&1 && rustup target list --installed 2>/dev/null | grep -qx "$desired"; then
                printf '%s' "$desired"
                return 0
            fi
            if command -v aarch64-linux-musl-gcc >/dev/null 2>&1 \
                && command -v rustup >/dev/null 2>&1 \
                && rustup target list --installed 2>/dev/null | grep -qx "$desired"; then
                printf '%s' "$desired"
                return 0
            fi
            rustc -vV | awk '/^host:/ { print $2 }'
            return 0
            ;;
        *)
            if command -v aarch64-linux-musl-gcc >/dev/null 2>&1 \
                && command -v rustup >/dev/null 2>&1 \
                && rustup target list --installed 2>/dev/null | grep -qx "$desired"; then
                printf '%s' "$desired"
                return 0
            fi
            echo "Error: Host architecture is '$host_arch' and cross-target '$desired' (or 'aarch64-linux-musl-gcc') is unavailable." >&2
            echo "Hint: Pass '--skip-build' to sync version metadata without overwriting the precompiled binary, or set MODULE_BUILD_TARGET." >&2
            return 1
            ;;
    esac
}

BUILD_TARGET="$(detect_build_target)"
BUILD_DIR="${MODULE_BUILD_DIR:-${DAILY_NEWS_BUILD_DIR:-$MODULE_DIR/target}}"

echo "==> Rebuilding '$PKG_NAME' release binary for v$VERSION (target: $BUILD_TARGET)..."
CARGO_TARGET_DIR="$BUILD_DIR" cargo build --release --locked --target "$BUILD_TARGET" --manifest-path "$CARGO_TOML"
RELEASE_BINARY="$BUILD_DIR/$BUILD_TARGET/release/$PKG_NAME"
if [[ ! -f "$RELEASE_BINARY" ]]; then
    echo "Error: expected release binary not found at $RELEASE_BINARY" >&2
    exit 1
fi
cp "$RELEASE_BINARY" "$MODULE_DIR/$PKG_NAME"
chmod +x "$MODULE_DIR/$PKG_NAME"

echo "==> Successfully synchronized all files for '$MODULE_ID' to version $VERSION!"
