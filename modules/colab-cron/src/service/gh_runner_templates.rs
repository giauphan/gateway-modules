//! Pure Validators & Artifact/Script Builders for GitHub Actions Self-Hosted Runners.

use crate::domain::{DomainError, GpuType};
use serde_json::{json, Value};

pub const ACTIONS_RUNNER_VERSION: &str = "2.339.0";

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
    format!(
        r#"set -euo pipefail
: "${{GITHUB_RUNNER_TOKEN:?Set GITHUB_RUNNER_TOKEN (from GitHub Settings -> Actions -> Runners or colab-cron)}}"
RUNNER_DIR="${{RUNNER_DIR:-/content/actions-runner}}"
mkdir -p "$RUNNER_DIR" && cd "$RUNNER_DIR"
ARCH="$(uname -m)"
if [ "$ARCH" = "aarch64" ] || [ "$ARCH" = "arm64" ]; then GHA_ARCH="arm64"; else GHA_ARCH="x64"; fi
LATEST_VER="$(curl -fsSL --max-time 10 https://api.github.com/repos/actions/runner/releases/latest 2>/dev/null | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"v\([^"]*\)".*/\1/p' | head -n1 || true)"
RUNNER_VER="${{LATEST_VER:-{ACTIONS_RUNNER_VERSION}}}"
TARBALL="actions-runner-linux-${{GHA_ARCH}}-${{RUNNER_VER}}.tar.gz"
if [ ! -x "./run.sh" ] || [ "$(cat .runner_version 2>/dev/null || true)" != "$RUNNER_VER" ]; then
  curl -fsSL -o "$TARBALL" "https://github.com/actions/runner/releases/download/v${{RUNNER_VER}}/${{TARBALL}}"
  tar xzf "$TARBALL" && rm -f "$TARBALL"
  printf '%s' "$RUNNER_VER" > .runner_version
fi
export RUNNER_ALLOW_RUNASROOT=1
./config.sh --unattended --url "https://github.com/{repo}" --token "$GITHUB_RUNNER_TOKEN" --name "{runner_name}" --labels "{labels_csv}" --replace{ephem_flag}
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

pub(crate) fn build_detached_runner_python(runner_bash_script: &str, reg_token: &str) -> String {
    let token_json = serde_json::to_string(reg_token).unwrap_or_else(|_| "\"\"".to_string());
    let script_json =
        serde_json::to_string(runner_bash_script).unwrap_or_else(|_| "\"\"".to_string());
    format!(
        r#"import os, subprocess, sys, time
subprocess.run(["pkill", "-f", "Runner.Listener|gh_runner_boot.sh"], check=False)
script_path = "/tmp/gh_runner_boot.sh"
log_path = "/tmp/gh-runner.log"
with open(script_path, "w", encoding="utf-8") as f:
    f.write({script_json})
os.chmod(script_path, 0o700)
env = os.environ.copy()
env["GITHUB_RUNNER_TOKEN"] = {token_json}
log_f = open(log_path, "wb")
proc = subprocess.Popen(
    ["nohup", "bash", script_path],
    env=env,
    stdin=subprocess.DEVNULL,
    stdout=log_f,
    stderr=subprocess.STDOUT,
    start_new_session=True,
)
time.sleep(3)
if proc.poll() is not None:
    tail = open(log_path, "r", encoding="utf-8", errors="replace").read()[-600:]
    sys.stderr.write(f"Runner exited early (code={{proc.returncode}}): {{tail}}\n")
    sys.exit(1)
print(f"STARTED pid={{proc.pid}} alive=True")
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
