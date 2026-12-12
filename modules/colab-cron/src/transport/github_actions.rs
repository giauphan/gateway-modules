//! Infrastructure Adapter: GitHub Actions Self-Hosted Runner REST API (`api.github.com`).

use crate::domain::DomainError;
use crate::ports::{GitHubActionsPort, GitHubActionsRunnerInfo, GitHubRegistrationToken};
use serde_json::Value;
use std::time::Duration;

const DEFAULT_GITHUB_API_BASE: &str = "https://api.github.com";

pub struct LiveGitHubActionsAdapter {
    api_base: String,
}

impl LiveGitHubActionsAdapter {
    #[must_use]
    pub fn new(api_base: Option<String>) -> Self {
        Self {
            api_base: api_base
                .map(|s| s.trim().trim_end_matches('/').to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| DEFAULT_GITHUB_API_BASE.to_string()),
        }
    }

    fn build_agent() -> ureq::Agent {
        ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(15)))
            .timeout_connect(Some(Duration::from_secs(5)))
            .build()
            .into()
    }
}

/// Validates and normalizes a GitHub Actions runner target: either `owner/repo` (repository)
/// or `org` (organization) strictly to prevent path traversal or SSRF injection.
///
/// # Errors
/// Returns `DomainError::Validation` if `raw` is not a safe `owner/repo` or `org` identifier.
pub fn validate_owner_repo(raw: &str) -> Result<String, DomainError> {
    let clean = raw.trim().trim_matches('/');
    let is_safe = |seg: &str| {
        !seg.is_empty()
            && seg.len() <= 100
            && seg != "."
            && seg != ".."
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    if let Some((owner, repo)) = clean.split_once('/') {
        if !is_safe(owner) || !is_safe(repo) {
            return Err(DomainError::Validation(format!(
                "invalid GitHub repo_full_name '{raw}'"
            )));
        }
        Ok(format!("{owner}/{repo}"))
    } else if is_safe(clean) {
        Ok(clean.to_string())
    } else {
        Err(DomainError::Validation(format!(
            "repo_full_name '{raw}' must be 'owner/repo' or 'org'"
        )))
    }
}

fn runners_api_prefix(api_base: &str, target: &str) -> String {
    if target.contains('/') {
        format!("{api_base}/repos/{target}/actions/runners")
    } else {
        format!("{api_base}/orgs/{target}/actions/runners")
    }
}

impl GitHubActionsPort for LiveGitHubActionsAdapter {
    fn create_registration_token(
        &self,
        repo_full_name: &str,
        github_pat: &str,
    ) -> Result<GitHubRegistrationToken, DomainError> {
        let repo = validate_owner_repo(repo_full_name)?;
        let pat = github_pat.trim();
        if pat.is_empty() {
            return Err(DomainError::Unauthorized(
                "GitHub PAT secret is empty (save GITHUB_TOKEN with repo/administration scope)"
                    .to_string(),
            ));
        }
        let url = format!(
            "{}/registration-token",
            runners_api_prefix(&self.api_base, &repo)
        );
        let agent = Self::build_agent();
        let mut resp = agent
            .post(&url)
            .header("Authorization", &format!("Bearer {pat}"))
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .header(
                "User-Agent",
                concat!("colab-cron/", env!("CARGO_PKG_VERSION")),
            )
            .send_empty()
            .map_err(|e| {
                DomainError::Unauthorized(format!(
                    "GitHub registration-token request failed for {repo}: {e}"
                ))
            })?;
        let val: Value = resp
            .body_mut()
            .read_json()
            .map_err(|e| DomainError::Dispatch(format!("invalid GitHub API JSON: {e}")))?;
        let token = val
            .get("token")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                DomainError::Unauthorized(
                    "GitHub API response missing registration 'token'".to_string(),
                )
            })?
            .to_string();
        let expires_at = val
            .get("expires_at")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        Ok(GitHubRegistrationToken { token, expires_at })
    }

    fn list_repo_runners(
        &self,
        repo_full_name: &str,
        github_pat: &str,
    ) -> Result<Vec<GitHubActionsRunnerInfo>, DomainError> {
        let repo = validate_owner_repo(repo_full_name)?;
        let pat = github_pat.trim();
        if pat.is_empty() {
            return Err(DomainError::Unauthorized(
                "GitHub PAT secret is empty (save GITHUB_TOKEN with repo/administration scope)"
                    .to_string(),
            ));
        }
        let url = format!("{}?per_page=100", runners_api_prefix(&self.api_base, &repo));
        let agent = Self::build_agent();
        let mut resp = agent
            .get(&url)
            .header("Authorization", &format!("Bearer {pat}"))
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .header(
                "User-Agent",
                concat!("colab-cron/", env!("CARGO_PKG_VERSION")),
            )
            .call()
            .map_err(|e| {
                DomainError::Unauthorized(format!("GitHub list runners failed for {repo}: {e}"))
            })?;
        let val: Value = resp
            .body_mut()
            .read_json()
            .map_err(|e| DomainError::Dispatch(format!("invalid GitHub runners JSON: {e}")))?;
        let items = val
            .get("runners")
            .and_then(Value::as_array)
            .map_or(&[][..], Vec::as_slice);
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            let labels = item
                .get("labels")
                .and_then(Value::as_array)
                .map_or_default(|arr| {
                    arr.iter()
                        .filter_map(|l| l.get("name").and_then(Value::as_str).map(str::to_string))
                        .collect()
                });
            out.push(GitHubActionsRunnerInfo {
                id: item.get("id").and_then(Value::as_u64).unwrap_or(0),
                name: item
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("unnamed")
                    .to_string(),
                os: item
                    .get("os")
                    .and_then(Value::as_str)
                    .unwrap_or("linux")
                    .to_string(),
                status: item
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("offline")
                    .to_string(),
                busy: item.get("busy").and_then(Value::as_bool).unwrap_or(false),
                labels,
            });
        }
        Ok(out)
    }

    fn delete_repo_runner(
        &self,
        repo_full_name: &str,
        runner_id: u64,
        github_pat: &str,
    ) -> Result<(), DomainError> {
        let repo = validate_owner_repo(repo_full_name)?;
        let pat = github_pat.trim();
        if pat.is_empty() {
            return Err(DomainError::Validation(
                "GitHub PAT secret is empty (save GITHUB_TOKEN with repo/administration scope)"
                    .to_string(),
            ));
        }
        if runner_id == 0 {
            return Err(DomainError::Validation(
                "runner_id must be a positive integer".to_string(),
            ));
        }
        let url = format!("{}/{runner_id}", runners_api_prefix(&self.api_base, &repo));
        let agent = Self::build_agent();
        agent
            .delete(&url)
            .header("Authorization", &format!("Bearer {pat}"))
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .header(
                "User-Agent",
                concat!("colab-cron/", env!("CARGO_PKG_VERSION")),
            )
            .call()
            .map_err(|e| {
                DomainError::Dispatch(format!(
                    "GitHub delete runner #{runner_id} failed for {repo}: {e}"
                ))
            })?;
        Ok(())
    }
}
