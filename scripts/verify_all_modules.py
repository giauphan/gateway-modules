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

ROOT = pathlib.Path(__file__).resolve().parents[1]
MODULES_DIR = ROOT / "modules"
HARD_LOC_LIMIT = 800
TARGET_LOC_WARN = 450

# Embedded client script templates compiled via include_str!(), not module source code.
LOC_EXEMPT_RELATIVE_PREFIXES = (
    "modules/proxy-guard/src/script_generator/camoufox_",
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


def check_loc_ceilings(mod_dir: pathlib.Path, is_rust: bool) -> int:
    checked = 0
    scan_paths: list[pathlib.Path] = []
    if is_rust:
        scan_paths.extend(sorted((mod_dir / "src").rglob("*.rs")))
    else:
        for p in sorted(mod_dir.rglob("*.py")):
            if "tests" not in p.parts and "__pycache__" not in p.parts:
                scan_paths.append(p)

    for path in scan_paths:
        rel = path.relative_to(ROOT).as_posix()
        if any(rel.startswith(prefix) for prefix in LOC_EXEMPT_RELATIVE_PREFIXES):
            continue
        lines = len(path.read_text(encoding="utf-8").splitlines())
        checked += 1
        if lines > HARD_LOC_LIMIT:
            fail(f"{rel} has {lines} lines (exceeds {HARD_LOC_LIMIT}-line Clean Architecture ceiling)")
    return checked


def count_module_tests(tests_dir: pathlib.Path) -> int:
    if not tests_dir.is_dir():
        return 0
    total = 0
    for p in sorted(tests_dir.rglob("*")):
        if not p.is_file():
            continue
        if p.suffix == ".rs":
            txt = p.read_text(encoding="utf-8")
            total += txt.count("#[test]") + txt.count("#[tokio::test]")
        elif p.suffix == ".py" and p.name.startswith("test_"):
            txt = p.read_text(encoding="utf-8")
            total += sum(1 for line in txt.splitlines() if line.strip().startswith("def test_"))
    return total


def verify_static_repo_gates() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    ci_yml = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    sonar_props = (ROOT / "sonar-project.properties").read_text(encoding="utf-8")

    mod_dirs = sorted(p for p in MODULES_DIR.iterdir() if p.is_dir() and not p.name.startswith("."))
    if not mod_dirs:
        fail("No modules discovered under modules/")

    total_checked_files = 0
    for mod_dir in mod_dirs:
        mid = mod_dir.name
        manifest_path = mod_dir / "module.json"
        if not manifest_path.is_file():
            fail(f"modules/{mid}/module.json is missing")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

        for req_key in ("id", "name", "version", "namespace", "entrypoint", "protocol", "capabilities"):
            if req_key not in manifest:
                fail(f"modules/{mid}/module.json missing required field '{req_key}'")
        if manifest["id"] != mid:
            fail(f"modules/{mid}/module.json id '{manifest['id']}' != directory '{mid}'")
        if manifest["protocol"] != "stdio-stream":
            fail(f"modules/{mid}/module.json protocol '{manifest['protocol']}' != 'stdio-stream'")
        if not str(manifest["namespace"]).startswith("/custom/"):
            fail(f"modules/{mid}/module.json namespace '{manifest['namespace']}' must start with '/custom/'")

        for tool in manifest.get("tools", []):
            if not tool.get("name") or not isinstance(tool.get("inputSchema"), dict):
                fail(f"modules/{mid}/module.json has malformed MCP tool entry: {tool}")

        launcher = mod_dir / manifest["entrypoint"]
        if not launcher.is_file() or not os.access(launcher, os.X_OK):
            fail(f"modules/{mid}/{manifest['entrypoint']} must exist and be executable (chmod +x)")

        mver = str(manifest["version"])
        rm_match = re.search(rf"\*\*`{re.escape(mid)}`\*\*[^|]*\|[^|]*\|\s*`([^`]+)`", readme)
        if not rm_match:
            fail(f"README.md module table is missing row for '{mid}'")
        if rm_match.group(1) != mver:
            fail(f"README.md version '{rm_match.group(1)}' != module.json '{mver}' for '{mid}'")

        if mid not in ci_yml:
            fail(f"Module '{mid}' is not registered in .github/workflows/ci.yml")

        cargo_toml = mod_dir / "Cargo.toml"
        is_rust = cargo_toml.is_file()
        if is_rust:
            cargo_data = tomllib.loads(cargo_toml.read_text(encoding="utf-8"))
            pkg_name = cargo_data["package"]["name"]
            cver = cargo_data["package"]["version"]
            if cver != mver:
                fail(f"modules/{mid}/Cargo.toml version '{cver}' != module.json '{mver}'")
            cargo_lock = mod_dir / "Cargo.lock"
            if not cargo_lock.is_file():
                fail(f"modules/{mid}/Cargo.lock is missing")
            lock_ver = parse_cargo_lock_pkg_version(cargo_lock, pkg_name)
            if lock_ver != cver:
                fail(f"modules/{mid}/Cargo.lock version '{lock_ver}' != Cargo.toml '{cver}'")
            if f"modules/{mid}/src" not in sonar_props:
                fail(f"sonar-project.properties sonar.sources is missing 'modules/{mid}/src'")
            if f"modules/{mid}/tests" not in sonar_props:
                fail(f"sonar-project.properties sonar.tests is missing 'modules/{mid}/tests'")
        else:
            dom_py = mod_dir / "facebook_suite" / "domain.py"
            if dom_py.is_file():
                m_py = re.search(r'^MODULE_VERSION\s*=\s*"([^"]+)"', dom_py.read_text(encoding="utf-8"), re.M)
                if m_py and m_py.group(1) != mver:
                    fail(f"{dom_py} MODULE_VERSION '{m_py.group(1)}' != module.json '{mver}'")

        test_count = count_module_tests(mod_dir / "tests")
        if test_count < 1:
            fail(f"modules/{mid}/tests has 0 discovered test cases")

        checked = check_loc_ceilings(mod_dir, is_rust=is_rust)
        total_checked_files += checked
        kind = "rust" if is_rust else "python"
        print(f"  [OK] {mid:24s} ({kind:6s}) v{mver:8s} | tests_dir={test_count:3d} | src_files<={HARD_LOC_LIMIT}L={checked:2d}")

    print(f"All {len(mod_dirs)} modules passed static architecture, CI-registration, SonarCloud, and version-sync gates ({total_checked_files} source files verified).")


def run_smoke_check(mid: str) -> None:
    mod_dir = MODULES_DIR / mid
    if not mod_dir.is_dir():
        fail(f"Unknown module '{mid}'")
    manifest = json.loads((mod_dir / "module.json").read_text(encoding="utf-8"))
    mver = manifest["version"]
    ns = manifest["namespace"].rstrip("/")
    launcher = mod_dir / manifest["entrypoint"]
    is_rust = (mod_dir / "Cargo.toml").is_file()

    if is_rust:
        pkg_name = tomllib.loads((mod_dir / "Cargo.toml").read_text(encoding="utf-8"))["package"]["name"]
        ver_out = subprocess.check_output([str(launcher), "--version"], cwd=str(mod_dir), text=True, timeout=10).strip()
        expected = f"{pkg_name} {mver}"
        if ver_out != expected:
            fail(f"{mid} --version returned '{ver_out}', expected '{expected}'")

    tmp = tempfile.mkdtemp(prefix=f"gw_smoke_{mid}_")
    try:
        env = dict(
            os.environ,
            HOME=tmp,
            GW_STATE_DIR=tmp,
            TOOLCASE_MODULE_STATE_DIR=tmp,
            COLAB_CRON_BASE_DIR=tmp,
            COLAB_CRON_HTTP_PORT="0",
            DAILY_NEWS_BASE_DIR=tmp,
            GEMINI_WEB_BASE_DIR=tmp,
            MCP_CONNECT_GEMINI_WEB_BASE_DIR=tmp,
            AGY_MCP_SECRET="ci-smoke-secret-0123456789abcdef",
            MUSE_AI_BASE_DIR=tmp,
            MUSE_AI_NO_DAEMON="1",
            PROXY_GUARD_BASE_DIR=tmp,
            FACEBOOK_SUITE_CONFIG_DIR=tmp,
        )
        frames = [{"id": "smoke-health", "method": "GET", "path": f"{ns}/health"}]
        if mid == "mcp-connect-gemini-web":
            frames.append({"id": "smoke-tools", "method": "GET", "path": f"{ns}/tools/list"})
        elif "mcp" in manifest.get("capabilities", []):
            frames.append({
                "id": "smoke-mcp-init",
                "method": "POST",
                "path": f"{ns}/mcp",
                "headers": {"content-type": "application/json"},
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
                "headers": {"content-type": "application/json"},
                "body": json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
            })

        payload = "\n".join(json.dumps(f) for f in frames) + "\n"
        proc = subprocess.run(
            [str(launcher)],
            cwd=str(mod_dir),
            input=payload,
            text=True,
            capture_output=True,
            env=env,
            timeout=20,
            check=True,
        )
        lines = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
        if len(lines) != len(frames):
            fail(f"{mid} stdio-stream expected {len(frames)} responses, got {len(lines)}: {proc.stdout!r}")

        health = lines[0]
        if health.get("status") != 200:
            fail(f"{mid} GET {ns}/health returned status {health.get('status')}: {health}")
        hbody = json.loads(health["body"]) if isinstance(health.get("body"), str) else health.get("body", {})
        if not (hbody.get("status") in ("healthy", "ok") or hbody.get("ok") is True or hbody.get("healthy") is True):
            fail(f"{mid} /health payload did not report healthy: {hbody}")

        if len(lines) == 3:
            init_resp = json.loads(lines[1]["body"]) if isinstance(lines[1].get("body"), str) else lines[1].get("body", {})
            tools_resp = json.loads(lines[2]["body"]) if isinstance(lines[2].get("body"), str) else lines[2].get("body", {})
            if lines[1].get("status") != 200 or "result" not in init_resp:
                fail(f"{mid} MCP initialize failed: {lines[1]}")
            if lines[2].get("status") != 200 or not isinstance(tools_resp.get("result", {}).get("tools"), list):
                fail(f"{mid} MCP tools/list failed: {lines[2]}")
        elif len(lines) == 2:
            if lines[1].get("status") != 200:
                fail(f"{mid} /tools/list failed: {lines[1]}")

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
