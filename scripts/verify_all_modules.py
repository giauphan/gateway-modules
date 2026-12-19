#!/usr/bin/env python3
"""Unified repository-wide architecture, version-sync, CI-coverage, and stdio-stream smoke gate."""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parents[1]
MODULES_DIR = ROOT / "modules"
HARD_LOC_LIMIT = 800
CARGO_TOML_NAME = "Cargo.toml"
CARGO_LOCK_NAME = "Cargo.lock"
MODULE_JSON_NAME = "module.json"
CONTENT_TYPE_JSON = "application/json"

# Embedded client script templates compiled via include_str!(), not module source code.
LOC_EXEMPT_RELATIVE_PREFIXES = (
    "modules/proxy-guard/src/script_generator/camoufox_",
)
REQUIRED_MANIFEST_KEYS = (
    "id",
    "name",
    "version",
    "namespace",
    "entrypoint",
    "protocol",
    "capabilities",
)


def fail(msg: str) -> None:
    print(f"ERROR: {msg}", file=sys.stderr)
    sys.exit(1)


def parse_cargo_lock_pkg_version(lock_path: pathlib.Path, pkg_name: str) -> str | None:
    data = tomllib.loads(lock_path.read_text(encoding="utf-8"))
    for pkg in data.get("package", []):
        if pkg.get("name") == pkg_name:
            return pkg.get("version")
    return None


def collect_source_files(mod_dir: pathlib.Path, is_rust: bool) -> list[pathlib.Path]:
    if is_rust:
        return sorted((mod_dir / "src").rglob("*.rs"))
    return [
        p
        for p in sorted(mod_dir.rglob("*.py"))
        if "tests" not in p.parts and "__pycache__" not in p.parts
    ]


def check_loc_ceilings(mod_dir: pathlib.Path, is_rust: bool) -> int:
    checked = 0
    for path in collect_source_files(mod_dir, is_rust):
        rel = path.relative_to(ROOT).as_posix()
        if rel.startswith(LOC_EXEMPT_RELATIVE_PREFIXES):
            continue
        lines = len(path.read_text(encoding="utf-8").splitlines())
        checked += 1
        if lines >= HARD_LOC_LIMIT:
            fail(f"{rel} has {lines} lines (reaches/exceeds <{HARD_LOC_LIMIT}-line Clean Architecture ceiling)")
    return checked


def count_file_tests(path: pathlib.Path) -> int:
    if path.suffix == ".rs":
        txt = path.read_text(encoding="utf-8")
        return txt.count("#[test]") + txt.count("#[tokio::test]")
    if path.suffix == ".py" and path.name.startswith("test_"):
        txt = path.read_text(encoding="utf-8")
        return sum(1 for line in txt.splitlines() if line.strip().startswith("def test_"))
    return 0


def count_module_tests(tests_dir: pathlib.Path) -> int:
    if not tests_dir.is_dir():
        return 0
    return sum(count_file_tests(p) for p in sorted(tests_dir.rglob("*")) if p.is_file())


def load_and_validate_manifest(mod_dir: pathlib.Path) -> dict[str, Any]:
    mid = mod_dir.name
    manifest_path = mod_dir / MODULE_JSON_NAME
    if not manifest_path.is_file():
        fail(f"modules/{mid}/{MODULE_JSON_NAME} is missing")
    manifest: dict[str, Any] = json.loads(manifest_path.read_text(encoding="utf-8"))

    missing = [k for k in REQUIRED_MANIFEST_KEYS if k not in manifest]
    if missing:
        fail(f"modules/{mid}/{MODULE_JSON_NAME} missing required fields: {missing}")
    if manifest["id"] != mid:
        fail(f"modules/{mid}/{MODULE_JSON_NAME} id '{manifest['id']}' != directory '{mid}'")
    if manifest["protocol"] != "stdio-stream":
        fail(f"modules/{mid}/{MODULE_JSON_NAME} protocol '{manifest['protocol']}' != 'stdio-stream'")
    if not str(manifest["namespace"]).startswith("/custom/"):
        fail(f"modules/{mid}/{MODULE_JSON_NAME} namespace '{manifest['namespace']}' must start with '/custom/'")

    validate_manifest_tools(mid, manifest.get("tools", []))
    launcher = mod_dir / manifest["entrypoint"]
    if not launcher.is_file() or not os.access(launcher, os.X_OK):
        fail(f"modules/{mid}/{manifest['entrypoint']} must exist and be executable (chmod +x)")
    return manifest


def validate_manifest_tools(mid: str, tools: list[dict[str, Any]]) -> None:
    for tool in tools:
        if not tool.get("name") or not isinstance(tool.get("inputSchema"), dict):
            fail(f"modules/{mid}/{MODULE_JSON_NAME} has malformed MCP tool entry: {tool}")


def validate_readme_and_ci_registration(mid: str, mver: str, readme: str, ci_yml: str) -> None:
    rm_match = re.search(rf"\*\*`{re.escape(mid)}`\*\*[^|]*\|[^|]*\|\s*`([^`]+)`", readme)
    if not rm_match:
        fail(f"README.md module table is missing row for '{mid}'")
    if rm_match.group(1) != mver:
        fail(f"README.md version '{rm_match.group(1)}' != {MODULE_JSON_NAME} '{mver}' for '{mid}'")
    if mid not in ci_yml:
        fail(f"Module '{mid}' is not registered in .github/workflows/ci.yml")


def validate_rust_crate_sync(mod_dir: pathlib.Path, mver: str, sonar_props: str) -> None:
    mid = mod_dir.name
    cargo_data = tomllib.loads((mod_dir / CARGO_TOML_NAME).read_text(encoding="utf-8"))
    pkg_name = cargo_data["package"]["name"]
    cver = cargo_data["package"]["version"]
    if cver != mver:
        fail(f"modules/{mid}/{CARGO_TOML_NAME} version '{cver}' != {MODULE_JSON_NAME} '{mver}'")

    cargo_lock = mod_dir / CARGO_LOCK_NAME
    if not cargo_lock.is_file():
        fail(f"modules/{mid}/{CARGO_LOCK_NAME} is missing")
    lock_ver = parse_cargo_lock_pkg_version(cargo_lock, pkg_name)
    if lock_ver != cver:
        fail(f"modules/{mid}/{CARGO_LOCK_NAME} version '{lock_ver}' != {CARGO_TOML_NAME} '{cver}'")
    if f"modules/{mid}/src" not in sonar_props or f"modules/{mid}/tests" not in sonar_props:
        fail(f"sonar-project.properties is missing 'modules/{mid}/src' or 'modules/{mid}/tests'")


def validate_python_module_sync(mod_dir: pathlib.Path, mver: str) -> None:
    for dom_py in sorted(mod_dir.glob("*/domain.py")):
        m_py = re.search(r'^MODULE_VERSION\s*=\s*"([^"]+)"', dom_py.read_text(encoding="utf-8"), re.M)
        if m_py and m_py.group(1) != mver:
            fail(f"{dom_py} MODULE_VERSION '{m_py.group(1)}' != {MODULE_JSON_NAME} '{mver}'")


def verify_single_module(mod_dir: pathlib.Path, readme: str, ci_yml: str, sonar_props: str) -> int:
    mid = mod_dir.name
    manifest = load_and_validate_manifest(mod_dir)
    mver = str(manifest["version"])
    validate_readme_and_ci_registration(mid, mver, readme, ci_yml)

    is_rust = (mod_dir / CARGO_TOML_NAME).is_file()
    if is_rust:
        validate_rust_crate_sync(mod_dir, mver, sonar_props)
    else:
        validate_python_module_sync(mod_dir, mver)

    test_count = count_module_tests(mod_dir / "tests")
    if test_count < 1:
        fail(f"modules/{mid}/tests has 0 discovered test cases")

    checked = check_loc_ceilings(mod_dir, is_rust=is_rust)
    kind = "rust" if is_rust else "python"
    print(f"  [OK] {mid:24s} ({kind:6s}) v{mver:8s} | tests_dir={test_count:3d} | src_files<={HARD_LOC_LIMIT}L={checked:2d}")
    return checked


def verify_static_repo_gates() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    ci_yml = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    sonar_props = (ROOT / "sonar-project.properties").read_text(encoding="utf-8")

    mod_dirs = sorted(p for p in MODULES_DIR.iterdir() if p.is_dir() and not p.name.startswith("."))
    if not mod_dirs:
        fail("No modules discovered under modules/")

    total_checked = sum(verify_single_module(d, readme, ci_yml, sonar_props) for d in mod_dirs)
    print(
        f"All {len(mod_dirs)} modules passed static architecture, CI-registration, "
        f"SonarCloud, and version-sync gates ({total_checked} source files verified)."
    )
    invariants_script = ROOT / "scripts" / "verify_museai_invariants.py"
    if invariants_script.is_file():
        subprocess.run([sys.executable, str(invariants_script)], cwd=str(ROOT), check=True)


def verify_binary_version(mod_dir: pathlib.Path, launcher: pathlib.Path, mver: str) -> None:
    if not (mod_dir / CARGO_TOML_NAME).is_file():
        return
    pkg_name = tomllib.loads((mod_dir / CARGO_TOML_NAME).read_text(encoding="utf-8"))["package"]["name"]
    ver_out = subprocess.check_output([str(launcher), "--version"], cwd=str(mod_dir), text=True, timeout=10).strip()
    expected = f"{pkg_name} {mver}"
    if ver_out != expected:
        fail(f"{mod_dir.name} --version returned '{ver_out}', expected '{expected}'")


def build_smoke_env(tmp: str) -> dict[str, str]:
    return {
        **os.environ,
        "HOME": tmp,
        "GW_STATE_DIR": tmp,
        "TOOLCASE_MODULE_STATE_DIR": tmp,
        "COLAB_CRON_BASE_DIR": tmp,
        "COLAB_CRON_HTTP_PORT": "0",
        "DAILY_NEWS_BASE_DIR": tmp,
        "GEMINI_WEB_BASE_DIR": tmp,
        "MCP_CONNECT_GEMINI_WEB_BASE_DIR": tmp,
        "AGY_MCP_SECRET": "ci-smoke-secret-0123456789abcdef",
        "MUSE_AI_BASE_DIR": tmp,
        "MUSE_AI_NO_DAEMON": "1",
        "PROXY_GUARD_BASE_DIR": tmp,
        "FACEBOOK_SUITE_CONFIG_DIR": tmp,
        "TIKTOK_STUDIO_CONFIG_DIR": tmp,
        "TIKTOK_STUDIO_MEDIA_DIR": tmp,
    }


def build_smoke_frames(mid: str, ns: str, capabilities: list[str]) -> list[dict[str, Any]]:
    frames: list[dict[str, Any]] = [{"id": "smoke-health", "method": "GET", "path": f"{ns}/health"}]
    if mid == "mcp-connect-gemini-web":
        frames.append({"id": "smoke-tools", "method": "GET", "path": f"{ns}/tools/list"})
        return frames
    if "mcp" not in capabilities:
        return frames

    frames.append({
        "id": "smoke-mcp-init",
        "method": "POST",
        "path": f"{ns}/mcp",
        "headers": {"content-type": CONTENT_TYPE_JSON},
        "body": json.dumps({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "ci-smoke", "version": "1.0.0"},
            },
        }),
    })
    frames.append({
        "id": "smoke-mcp-tools",
        "method": "POST",
        "path": f"{ns}/mcp",
        "headers": {"content-type": CONTENT_TYPE_JSON},
        "body": json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
    })
    return frames


def decode_frame_body(frame: dict[str, Any]) -> dict[str, Any]:
    raw = frame.get("body", {})
    return json.loads(raw) if isinstance(raw, str) else raw


def verify_health_response(mid: str, ns: str, health: dict[str, Any]) -> None:
    if health.get("status") != 200:
        fail(f"{mid} GET {ns}/health returned status {health.get('status')}: {health}")
    hbody = decode_frame_body(health)
    is_healthy = (
        hbody.get("status") in ("healthy", "ok")
        or hbody.get("ok") is True
        or hbody.get("healthy") is True
    )
    if not is_healthy:
        fail(f"{mid} /health payload did not report healthy: {hbody}")


def verify_mcp_responses(mid: str, lines: list[dict[str, Any]]) -> None:
    if len(lines) == 2 and lines[1].get("status") != 200:
        fail(f"{mid} /tools/list failed: {lines[1]}")
    if len(lines) != 3:
        return
    init_resp = decode_frame_body(lines[1])
    tools_resp = decode_frame_body(lines[2])
    if lines[1].get("status") != 200 or "result" not in init_resp:
        fail(f"{mid} MCP initialize failed: {lines[1]}")
    if lines[2].get("status") != 200 or not isinstance(tools_resp.get("result", {}).get("tools"), list):
        fail(f"{mid} MCP tools/list failed: {lines[2]}")


def run_smoke_check(mid: str) -> None:
    mod_dir = MODULES_DIR / mid
    if not mod_dir.is_dir():
        fail(f"Unknown module '{mid}'")
    manifest = json.loads((mod_dir / MODULE_JSON_NAME).read_text(encoding="utf-8"))
    mver = str(manifest["version"])
    ns = str(manifest["namespace"]).rstrip("/")
    launcher = mod_dir / manifest["entrypoint"]

    verify_binary_version(mod_dir, launcher, mver)
    frames = build_smoke_frames(mid, ns, manifest.get("capabilities", []))
    payload = "\n".join(json.dumps(f) for f in frames) + "\n"

    tmp = tempfile.mkdtemp(prefix=f"gw_smoke_{mid}_")
    try:
        proc = subprocess.run(
            [str(launcher)],
            cwd=str(mod_dir),
            input=payload,
            text=True,
            capture_output=True,
            env=build_smoke_env(tmp),
            timeout=20,
            check=True,
        )
        lines = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
        if len(lines) != len(frames):
            fail(f"{mid} stdio-stream expected {len(frames)} responses, got {len(lines)}: {proc.stdout!r}")

        verify_health_response(mid, ns, lines[0])
        verify_mcp_responses(mid, lines)
        print(f"  [SMOKE OK] {mid} v{mver}: stdio-stream /health + MCP framing verified ({len(lines)} frames)")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--smoke", metavar="MODULE_ID", help="Run live stdio-stream /health + MCP smoke check")
    args = parser.parse_args()
    if args.smoke:
        run_smoke_check(args.smoke)
    else:
        verify_static_repo_gates()


if __name__ == "__main__":
    main()
