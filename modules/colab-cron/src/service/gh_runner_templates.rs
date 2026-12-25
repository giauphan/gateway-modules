//! Pure Validators & Artifact/Script Builders for GitHub Actions Self-Hosted Runners.

use crate::domain::{DomainError, GpuType};
use serde_json::{json, Value};

pub const ACTIONS_RUNNER_VERSION: &str = "2.339.0";

const LOCAL_COLAB_KERNEL_PULSE_PY: &str = r#"import json, os, subprocess, sys, time, urllib.request, uuid
def any_runner_alive():
    return subprocess.run(
        ["pgrep", "-f", "Runner\\.Listener|gh_runner_boot_"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    ).returncode == 0
while any_runner_alive():
    try:
        urllib.request.urlopen("http://127.0.0.1:8080/api/status", timeout=5).read()
        kernels = json.loads(urllib.request.urlopen("http://127.0.0.1:8080/api/kernels", timeout=5).read().decode())
        import websocket
        for k in kernels:
            if k.get("execution_state") == "idle" and k.get("id"):
                ws = websocket.create_connection(f"ws://127.0.0.1:8080/api/kernels/{k['id']}/channels", timeout=5)
                ws.send(json.dumps({
                    "header": {
                        "msg_id": uuid.uuid4().hex,
                        "username": "colab",
                        "session": uuid.uuid4().hex,
                        "msg_type": "kernel_info_request",
                        "version": "5.3",
                    },
                    "parent_header": {},
                    "metadata": {},
                    "content": {},
                    "channel": "shell",
                }))
                ws.recv()
                ws.close()
    except Exception:
        pass
    for _ in range(24):
        if not any_runner_alive():
            sys.exit(0)
        time.sleep(5)
"#;

pub(crate) fn validate_registration_token(raw: &str) -> Result<String, DomainError> {
    let clean = raw.trim();
    if clean.is_empty()
        || clean.len() > 256
        || clean
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '\'' | '"' | '\\'))
    {
        return Err(DomainError::Validation(
            "registration_token must be 1..=256 non-whitespace printable characters without quotes"
                .to_string(),
        ));
    }
    Ok(clean.to_string())
}

pub(crate) fn sanitize_runner_token(raw: &str, fallback: &str) -> Result<String, DomainError> {
    let candidate = if raw.trim().is_empty() {
        fallback
    } else {
        raw.trim()
    };
    if candidate.len() > 64
        || !candidate
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(DomainError::Validation(format!(
            "runner_name '{candidate}' must match [A-Za-z0-9_.-]{{1,64}}"
        )));
    }
    Ok(candidate.to_string())
}

pub(crate) fn gpu_label(gpu: &GpuType) -> &str {
    match gpu {
        GpuType::Cpu => "CPU",
        GpuType::T4 => "T4",
        GpuType::L4 => "L4",
        GpuType::V100 => "V100",
        GpuType::A100 => "A100",
        GpuType::TpuV2 => "TPU_V2",
        GpuType::Custom(s) => s.as_str(),
    }
}

pub(crate) fn sanitize_labels(raw: &[String], gpu: &GpuType) -> Result<Vec<String>, DomainError> {
    let mut out: Vec<String> = Vec::new();
    let defaults = ["self-hosted", "linux", "colab", gpu_label(gpu)];
    for item in raw
        .iter()
        .map(String::as_str)
        .chain(defaults.iter().copied())
    {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.len() > 48
            || !trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(DomainError::Validation(format!(
                "invalid runner label '{trimmed}'"
            )));
        }
        if !out
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(trimmed))
        {
            out.push(trimmed.to_string());
        }
    }
    Ok(out)
}

pub(crate) fn build_runner_bash_script(
    repo: &str,
    runner_name: &str,
    labels_csv: &str,
    ephem_flag: &str,
) -> String {
    let fallback_prefix = runner_name
        .get(..runner_name.len().min(56))
        .unwrap_or(runner_name)
        .trim_end_matches('-');
    format!(
        r#"set -euo pipefail
: "${{GITHUB_RUNNER_TOKEN:?Set GITHUB_RUNNER_TOKEN (from GitHub Settings -> Actions -> Runners or colab-cron)}}"
RUNNER_ROOT="${{RUNNER_ROOT:-/content/actions-runner}}"
RUNNER_DIR="${{RUNNER_DIR:-${{RUNNER_ROOT}}/{runner_name}}}"
CACHE_DIR="${{RUNNER_ROOT}}/.cache"
mkdir -p "$RUNNER_DIR" "$CACHE_DIR" && cd "$RUNNER_DIR"
ARCH="$(uname -m)"
if [ "$ARCH" = "aarch64" ] || [ "$ARCH" = "arm64" ]; then GHA_ARCH="arm64"; else GHA_ARCH="x64"; fi
LATEST_VER="$(curl -fsSL --max-time 10 https://api.github.com/repos/actions/runner/releases/latest 2>/dev/null | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"v\([^"]*\)".*/\1/p' | head -n1 || true)"
RUNNER_VER="${{LATEST_VER:-{ACTIONS_RUNNER_VERSION}}}"
TARBALL="actions-runner-linux-${{GHA_ARCH}}-${{RUNNER_VER}}.tar.gz"
CACHED_TAR="${{CACHE_DIR}}/${{TARBALL}}"
if [ ! -x "./run.sh" ] || [ "$(cat .runner_version 2>/dev/null || true)" != "$RUNNER_VER" ]; then
  if [ ! -s "$CACHED_TAR" ]; then
    curl -fsSL -o "${{CACHED_TAR}}.tmp.$$" "https://github.com/actions/runner/releases/download/v${{RUNNER_VER}}/${{TARBALL}}"
    mv -f "${{CACHED_TAR}}.tmp.$$" "$CACHED_TAR"
  fi
  tar xzf "$CACHED_TAR"
  printf '%s' "$RUNNER_VER" > .runner_version
fi
export RUNNER_ALLOW_RUNASROOT=1
rm -f .runner .credentials .credentials_rsaparams
if ! ./config.sh --unattended --url "https://github.com/{repo}" --token "$GITHUB_RUNNER_TOKEN" --name "{runner_name}" --labels "{labels_csv}" --replace{ephem_flag}; then
  rm -f .runner .credentials .credentials_rsaparams
  FALLBACK_NAME="{fallback_prefix}-r$(date +%s | tail -c 6)"
  ./config.sh --unattended --url "https://github.com/{repo}" --token "$GITHUB_RUNNER_TOKEN" --name "$FALLBACK_NAME" --labels "{labels_csv}" --replace{ephem_flag}
fi
exec ./run.sh
"#
    )
}

pub(crate) fn build_colab_cell_snippet(
    repo: &str,
    runner_name: &str,
    labels_csv: &str,
    ephem_flag: &str,
    reg_token: Option<&str>,
) -> String {
    let token_val = reg_token.unwrap_or("<PASTE_REGISTRATION_TOKEN>");
    format!(
        r#"import os, subprocess
os.environ.setdefault("GITHUB_RUNNER_TOKEN", "{token_val}")
script = r'''
{script}'''
subprocess.run(["bash", "-lc", script], check=True)"#,
        script = build_runner_bash_script(repo, runner_name, labels_csv, ephem_flag)
    )
}

pub(crate) fn build_detached_runner_python(
    runner_name: &str,
    runner_bash_script: &str,
    reg_token: &str,
) -> String {
    let name_json = serde_json::to_string(runner_name).unwrap_or_else(|_| "\"runner\"".to_string());
    let token_json = serde_json::to_string(reg_token).unwrap_or_else(|_| "\"\"".to_string());
    let script_json =
        serde_json::to_string(runner_bash_script).unwrap_or_else(|_| "\"\"".to_string());
    let pulse_json =
        serde_json::to_string(LOCAL_COLAB_KERNEL_PULSE_PY).unwrap_or_else(|_| "\"\"".to_string());
    format!(
        r#"import os, signal, subprocess, sys, time
rname = {name_json}
target_dir = f"/content/actions-runner/{{rname}}"
script_path = f"/tmp/gh_runner_boot_{{rname}}.sh"
log_path = f"/tmp/gh-runner-{{rname}}.log"
for entry in os.listdir("/proc"):
    if not entry.isdigit():
        continue
    pid = int(entry)
    if pid == os.getpid():
        continue
    try:
        cmd = open(f"/proc/{{pid}}/cmdline", "rb").read().decode("utf-8", "ignore")
        cwd = os.readlink(f"/proc/{{pid}}/cwd") if os.path.exists(f"/proc/{{pid}}/cwd") else ""
        if script_path in cmd or target_dir in cmd or cwd == target_dir or cwd.startswith(target_dir + "/"):
            os.kill(pid, signal.SIGTERM)
    except OSError:
        pass
with open(script_path, "w", encoding="utf-8") as f:
    f.write({script_json})
os.chmod(script_path, 0o700)
env = os.environ.copy()
env["GITHUB_RUNNER_TOKEN"] = {token_json}
env["RUNNER_DIR"] = target_dir
log_f = open(log_path, "wb")
proc = subprocess.Popen(
    ["nohup", "bash", script_path],
    env=env,
    stdin=subprocess.DEVNULL,
    stdout=log_f,
    stderr=subprocess.STDOUT,
    start_new_session=True,
)
pulse_path = "/tmp/gh_colab_keepalive.py"
pulse_pid_file = "/tmp/gh_colab_keepalive.pid"
need_pulse = True
if os.path.isfile(pulse_pid_file):
    try:
        kpid = int(open(pulse_pid_file).read().strip())
        os.kill(kpid, 0)
        if "gh_colab_keepalive.py" in open(f"/proc/{{kpid}}/cmdline", "rb").read().decode("utf-8", "ignore"):
            need_pulse = False
    except (OSError, ValueError):
        pass
if need_pulse:
    with open(pulse_path, "w", encoding="utf-8") as pf:
        pf.write({pulse_json})
    os.chmod(pulse_path, 0o700)
    kproc = subprocess.Popen(
        ["nohup", sys.executable, pulse_path],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    with open(pulse_pid_file, "w", encoding="utf-8") as kf:
        kf.write(str(kproc.pid))
time.sleep(3)
if proc.poll() is not None:
    tail = open(log_path, "r", encoding="utf-8", errors="replace").read()[-600:]
    sys.stderr.write(f"Runner exited early (code={{proc.returncode}}): {{tail}}\n")
    sys.exit(1)
print(f"STARTED runner={{rname}} pid={{proc.pid}} alive=True")
"#
    )
}

pub(crate) fn build_runner_notebook(
    repo: &str,
    runner_name: &str,
    labels_csv: &str,
    snippet: &str,
) -> Value {
    let lines: Vec<String> = snippet.lines().map(|l| format!("{l}\n")).collect();
    json!({
        "nbformat": 4,
        "nbformat_minor": 5,
        "metadata": {
            "kernelspec": { "display_name": "Python 3", "language": "python", "name": "python3" },
            "colab": { "name": format!("GitHub_Runner_{runner_name}.ipynb"), "provenance": [] }
        },
        "cells": [
            {
                "cell_type": "markdown",
                "metadata": {},
                "source": [
                    format!("# 🚀 GitHub Actions Self-Hosted Runner (`{repo}`)\n"),
                    format!("- **Runner Name**: `{runner_name}`\n"),
                    format!("- **Labels**: `{labels_csv}`\n"),
                    "- Use `runs-on: [self-hosted, colab]` in `.github/workflows/*.yml`.\n"
                ]
            },
            {
                "cell_type": "code",
                "execution_count": null,
                "metadata": {},
                "outputs": [],
                "source": lines
            }
        ]
    })
}
