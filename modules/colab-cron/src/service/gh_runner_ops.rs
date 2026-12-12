//! Application Layer: 1-Click GitHub Actions Self-Hosted Runner (`runs-on: self-hosted`) on Google Colab.

use crate::domain::{CreateTaskInput, DomainError, GpuType, SecretName};
use crate::ports::{ColabRuntimeInfo, GitHubActionsRunnerInfo, GitHubRegistrationToken};
use crate::service::ColabCronService;
use crate::transport::github_actions::validate_owner_repo;
use serde::Serialize;
use serde_json::{json, Value};

const ACTIONS_RUNNER_VERSION: &str = "2.323.0";

#[derive(Debug, Clone)]
pub struct GitHubRunnerSpec {
    pub repo_full_name: String,
    pub runner_name: String,
    pub labels: Vec<String>,
    pub ephemeral: bool,
    pub gpu: GpuType,
    pub account_id: Option<String>,
    pub github_secret_name: String,
    pub registration_token: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GitHubRunnerBundle {
    pub repo_full_name: String,
    pub runner_name: String,
    pub labels: Vec<String>,
    pub ephemeral: bool,
    pub runner_script: String,
    pub colab_cell_snippet: String,
    pub workflow_yaml_example: String,
    pub notebook: Value,
}

#[derive(Debug, Clone, Serialize)]
pub struct GitHubRunnerLaunchResult {
    pub repo_full_name: String,
    pub runner_name: String,
    pub labels: Vec<String>,
    pub token_expires_at: String,
    pub provisioned_runtime: Option<ColabRuntimeInfo>,
    pub dispatched_task_id: Option<String>,
    pub status_message: String,
    pub bundle: GitHubRunnerBundle,
}

#[derive(Debug, Clone, Serialize)]
pub struct GitHubRunnerBatchResult {
    pub repo_full_name: String,
    pub count: usize,
    pub launched: Vec<GitHubRunnerLaunchResult>,
    pub summary_message: String,
}

impl ColabCronService {
    fn resolve_github_pat(&self, raw_secret_name: &str) -> Result<String, DomainError> {
        let name_str = if raw_secret_name.trim().is_empty() {
            "GITHUB_TOKEN"
        } else {
            raw_secret_name.trim()
        };
        let secret_name = SecretName::parse(name_str)?;
        self.sync_from_storage();
        self.get_secret_value(&secret_name)?
            .filter(|v| !v.trim().is_empty())
            .ok_or_else(|| {
                DomainError::Validation(format!(
                    "Secret '{secret_name}' not found — save a GitHub PAT (repo/administration scope) first"
                ))
            })
    }

    /// Requests a short-lived GitHub Actions runner registration token for `owner/repo`.
    ///
    /// # Errors
    /// Returns `DomainError` if `repo_full_name`, PAT secret, or GitHub API call fails.
    pub fn create_github_runner_token(
        &self,
        repo_full_name: &str,
        secret_name: &str,
    ) -> Result<GitHubRegistrationToken, DomainError> {
        let repo = validate_owner_repo(repo_full_name)?;
        let pat = self.resolve_github_pat(secret_name)?;
        self.github_actions.create_registration_token(&repo, &pat)
    }

    /// Lists live GitHub Actions self-hosted runners on `owner/repo`.
    ///
    /// # Errors
    /// Returns `DomainError` if `repo_full_name`, PAT secret, or GitHub API call fails.
    pub fn list_github_repo_runners(
        &self,
        repo_full_name: &str,
        secret_name: &str,
    ) -> Result<Vec<GitHubActionsRunnerInfo>, DomainError> {
        let repo = validate_owner_repo(repo_full_name)?;
        let pat = self.resolve_github_pat(secret_name)?;
        self.github_actions.list_repo_runners(&repo, &pat)
    }

    /// Generates a hardened Bash script, 1-click Colab cell, and `.ipynb` notebook that
    /// registers a Google Colab VM as a native GitHub Actions `self-hosted` runner.
    ///
    /// # Errors
    /// Returns `DomainError::Validation` if `repo_full_name`, `runner_name`, or `labels` are invalid.
    pub fn generate_github_runner_bundle(
        &self,
        spec: &GitHubRunnerSpec,
    ) -> Result<GitHubRunnerBundle, DomainError> {
        let repo = validate_owner_repo(&spec.repo_full_name)?;
        let runner_name =
            sanitize_runner_token(&spec.runner_name, &format!("colab-runner-{}", self.now()))?;
        let labels = sanitize_labels(&spec.labels, &spec.gpu)?;
        let labels_csv = labels.join(",");
        let ephem_flag = if spec.ephemeral { " --ephemeral" } else { "" };
        let clean_reg_tok = spec
            .registration_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(validate_registration_token)
            .transpose()?;

        let runner_script = build_runner_bash_script(&repo, &runner_name, &labels_csv, ephem_flag);
        let colab_cell_snippet = build_colab_cell_snippet(
            &repo,
            &runner_name,
            &labels_csv,
            ephem_flag,
            clean_reg_tok.as_deref(),
        );
        let workflow_yaml_example = "jobs:\n  build:\n    runs-on: [self-hosted, colab]\n    steps:\n      - uses: actions/checkout@v4\n      - run: uname -a && nvidia-smi || true".to_string();
        let notebook = build_runner_notebook(&repo, &runner_name, &labels_csv, &colab_cell_snippet);

        Ok(GitHubRunnerBundle {
            repo_full_name: repo,
            runner_name,
            labels,
            ephemeral: spec.ephemeral,
            runner_script,
            colab_cell_snippet,
            workflow_yaml_example,
            notebook,
        })
    }

    /// 1-click launch: obtains a short-lived GitHub Actions registration token, optionally
    /// provisions a Colab runtime on `spec.account_id`, dispatches a runner boot task if an
    /// eligible Colab pull-worker is online, and always returns the ready-to-run `.ipynb` bundle.
    ///
    /// # Errors
    /// Returns `DomainError` if validation, PAT lookup, or GitHub registration-token API fails.
    pub fn launch_github_runner_on_colab(
        &self,
        spec: &GitHubRunnerSpec,
        auto_provision: bool,
    ) -> Result<GitHubRunnerLaunchResult, DomainError> {
        let reg = if let Some(raw_tok) = spec
            .registration_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            GitHubRegistrationToken {
                token: validate_registration_token(raw_tok)?,
                expires_at: "direct-token".to_string(),
            }
        } else {
            let repo = validate_owner_repo(&spec.repo_full_name)?;
            self.create_github_runner_token(&repo, &spec.github_secret_name)?
        };
        let mut effective_spec = spec.clone();
        effective_spec.registration_token = Some(reg.token.clone());
        let bundle = self.generate_github_runner_bundle(&effective_spec)?;

        let mut provisioned_runtime = None;
        let mut provision_note = String::new();
        if auto_provision {
            if let Some(ref acc_id) = spec.account_id {
                if !acc_id.trim().is_empty() {
                    match self.provision_runtime_for_account(acc_id, Some(spec.gpu.clone())) {
                        Ok(rt) => {
                            provision_note = format!(
                                "Provisioned Colab runtime '{}' on '{}'. ",
                                rt.name, acc_id
                            );
                            provisioned_runtime = Some(rt);
                        }
                        Err(e) => {
                            provision_note = format!("Runtime auto-provision skipped ({e}). ");
                        }
                    }
                }
            }
        }

        // Dispatch immediately to an online Colab pull-worker if one is connected
        let has_online_worker = self.list_workers().is_ok_and(|ws| {
            ws.iter().any(|w| {
                matches!(
                    w.status,
                    crate::domain::WorkerStatus::Online | crate::domain::WorkerStatus::Busy
                )
            })
        });

        let mut dispatched_task_id = None;
        let status_message = if has_online_worker {
            let cmd = format!(
                "GITHUB_RUNNER_TOKEN='{}' bash -c '{}'",
                reg.token.replace('\'', "'\"'\"'"),
                bundle.runner_script.replace('\'', "'\"'\"'")
            );
            let meta = json!({
                "kind": "github_self_hosted_runner",
                "repo": bundle.repo_full_name,
                "runner_name": bundle.runner_name,
                "labels": bundle.labels
            })
            .to_string();
            let task = self.create_task(&CreateTaskInput {
                id: None,
                title: Some(format!(
                    "GH Self-Hosted Runner: {} ({})",
                    bundle.repo_full_name, bundle.runner_name
                )),
                command: Some(cmd),
                pipeline_id: None,
                required_gpu: Some(gpu_label(&spec.gpu).to_string()),
                metadata_json: Some(meta),
            })?;
            let dispatched = self.run_task(task.id.as_str())?;
            dispatched_task_id = Some(dispatched.id.as_str().to_string());
            format!(
                "{provision_note}Dispatched GitHub Actions runner '{}' (task {}) to your online Colab worker!",
                bundle.runner_name, dispatched.id
            )
        } else {
            format!(
                "{provision_note}Registration token ready (expires {}). Download the .ipynb or copy the Colab cell below to boot '{}' on Google Colab.",
                reg.expires_at, bundle.runner_name
            )
        };

        Ok(GitHubRunnerLaunchResult {
            repo_full_name: bundle.repo_full_name.clone(),
            runner_name: bundle.runner_name.clone(),
            labels: bundle.labels.clone(),
            token_expires_at: reg.expires_at,
            provisioned_runtime,
            dispatched_task_id,
            status_message,
            bundle,
        })
    }

    /// Launches `count` (`1..=16`) uniquely named GitHub Actions self-hosted runners in one click,
    /// round-robining across all enabled logged-in Colab accounts when `spec.account_id` is omitted.
    ///
    /// # Errors
    /// Returns `DomainError` if `count` is out of range, validation fails, or token lookup fails.
    pub fn launch_github_runner_batch(
        &self,
        spec: &GitHubRunnerSpec,
        count: usize,
        auto_provision: bool,
    ) -> Result<GitHubRunnerBatchResult, DomainError> {
        if count == 0 || count > 16 {
            return Err(DomainError::Validation(
                "count must be between 1 and 16".to_string(),
            ));
        }
        let repo = validate_owner_repo(&spec.repo_full_name)?;
        let reg = if let Some(raw_tok) = spec
            .registration_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            GitHubRegistrationToken {
                token: validate_registration_token(raw_tok)?,
                expires_at: "direct-token".to_string(),
            }
        } else {
            self.create_github_runner_token(&repo, &spec.github_secret_name)?
        };
        let account_pool: Vec<String> = if let Some(ref explicit) = spec.account_id {
            vec![explicit.clone()]
        } else {
            self.list_colab_accounts()?
                .into_iter()
                .filter(|a| a.enabled)
                .map(|a| a.id.as_str().to_string())
                .collect()
        };
        let base_name = sanitize_runner_token(
            &spec.runner_name,
            &format!("colab-{}", gpu_label(&spec.gpu).to_ascii_lowercase()),
        )?;
        let mut launched = Vec::with_capacity(count);
        for idx in 0..count {
            let mut item_spec = spec.clone();
            item_spec.repo_full_name.clone_from(&repo);
            item_spec.runner_name = format!("{base_name}-{}", idx + 1);
            item_spec.registration_token = Some(reg.token.clone());
            item_spec.account_id = account_pool.get(idx % account_pool.len().max(1)).cloned();
            launched.push(self.launch_github_runner_on_colab(&item_spec, auto_provision)?);
        }
        let dispatched = launched
            .iter()
            .filter(|l| l.dispatched_task_id.is_some())
            .count();
        let summary_message = format!(
            "Prepared {count} GitHub runner(s) for '{repo}' ({dispatched} auto-dispatched to online Colab workers)."
        );
        Ok(GitHubRunnerBatchResult {
            repo_full_name: repo,
            count,
            launched,
            summary_message,
        })
    }
}

fn validate_registration_token(raw: &str) -> Result<String, DomainError> {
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

fn sanitize_runner_token(raw: &str, fallback: &str) -> Result<String, DomainError> {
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

fn gpu_label(gpu: &GpuType) -> &str {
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

fn sanitize_labels(raw: &[String], gpu: &GpuType) -> Result<Vec<String>, DomainError> {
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

fn build_runner_bash_script(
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
TARBALL="actions-runner-linux-${{GHA_ARCH}}-{ACTIONS_RUNNER_VERSION}.tar.gz"
if [ ! -x "./run.sh" ]; then
  curl -fsSL -o "$TARBALL" "https://github.com/actions/runner/releases/download/v{ACTIONS_RUNNER_VERSION}/${{TARBALL}}"
  tar xzf "$TARBALL" && rm -f "$TARBALL"
fi
export RUNNER_ALLOW_RUNASROOT=1
./config.sh --unattended --url "https://github.com/{repo}" --token "$GITHUB_RUNNER_TOKEN" --name "{runner_name}" --labels "{labels_csv}" --replace{ephem_flag}
exec ./run.sh
"#
    )
}

fn build_colab_cell_snippet(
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

fn build_runner_notebook(repo: &str, runner_name: &str, labels_csv: &str, snippet: &str) -> Value {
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
