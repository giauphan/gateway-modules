//! Multi-Repo / Multi-Token Bulk Parser & Launcher for GitHub Actions Self-Hosted Runners.

use crate::domain::DomainError;
use crate::service::gh_runner_ops::{GitHubRunnerBatchResult, GitHubRunnerSpec};
use crate::service::ColabCronService;
use crate::transport::github_actions::validate_owner_repo;
use std::collections::HashSet;

const MAX_MULTI_TOTAL_RUNNERS: usize = 32;

#[derive(Debug, Clone)]
pub struct MultiRepoRunnerEntry {
    pub repo_full_name: String,
    pub registration_token: Option<String>,
    pub count: usize,
    pub runner_name: Option<String>,
}

/// Parses multi-line runner definitions into structured `MultiRepoRunnerEntry` items.
///
/// Supported line formats (blank lines and `#` comments are ignored):
/// - `owner/repo = AXXXX_TOKEN` (count defaults to 1)
/// - `owner/repo = AXXXX_TOKEN x2` or `owner/repo = AXXXX_TOKEN (x2)`
/// - `owner/repo, AXXXX_TOKEN, 2`
/// - `./config.sh --url https://github.com/owner/repo --token AXXXX_TOKEN`
///
/// # Errors
/// Returns `DomainError::Validation` if a non-empty line cannot be parsed or yields invalid targets/counts.
pub fn parse_multi_repo_bulk_text(raw: &str) -> Result<Vec<MultiRepoRunnerEntry>, DomainError> {
    let mut entries = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let parsed = parse_single_bulk_line(trimmed)
            .map_err(|e| DomainError::Validation(format!("line {}: {e}", idx + 1)))?;
        entries.push(parsed);
    }
    if entries.is_empty() {
        return Err(DomainError::Validation(
            "Enter at least one 'owner/repo = TOKEN' or './config.sh --url ... --token ...' line"
                .to_string(),
        ));
    }
    Ok(entries)
}

fn parse_single_bulk_line(line: &str) -> Result<MultiRepoRunnerEntry, String> {
    if line.contains("--url") && line.contains("--token") {
        return parse_config_sh_line(line);
    }
    let (raw_target, rest) = if let Some((lhs, rhs)) = line.split_once('=') {
        (lhs.trim(), rhs.trim())
    } else if let Some((lhs, rhs)) = line.split_once(',') {
        (lhs.trim(), rhs.trim())
    } else {
        return Err(
            "expected 'owner/repo = TOKEN [xN]' or './config.sh --url ... --token ...'".to_string(),
        );
    };

    let target = normalize_target(raw_target)?;
    let parts: Vec<&str> = rest
        .split(|c: char| c.is_whitespace() || c == ',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    let token = parts
        .first()
        .copied()
        .map(|t| t.trim_matches('"').trim_matches('\''))
        .filter(|t| !t.is_empty())
        .ok_or_else(|| "missing registration token".to_string())?;
    let count = match parts.get(1) {
        Some(raw_cnt) => parse_count_hint(raw_cnt)?,
        None => 1,
    };
    Ok(MultiRepoRunnerEntry {
        repo_full_name: target,
        registration_token: Some(token.to_string()),
        count,
        runner_name: None,
    })
}

fn parse_config_sh_line(line: &str) -> Result<MultiRepoRunnerEntry, String> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    let mut url_val: Option<&str> = None;
    let mut tok_val: Option<&str> = None;
    let mut count = 1usize;
    let mut i = 0;
    while i < tokens.len() {
        match tokens[i] {
            "--url" => {
                if let Some(v) = tokens.get(i + 1) {
                    url_val = Some(v.trim_matches('"').trim_matches('\''));
                    i += 1;
                }
            }
            "--token" => {
                if let Some(v) = tokens.get(i + 1) {
                    tok_val = Some(v.trim_matches('"').trim_matches('\''));
                    i += 1;
                }
            }
            other if other.starts_with('x') || other.starts_with("(x") => {
                if let Ok(c) = parse_count_hint(other) {
                    count = c;
                }
            }
            _ => {}
        }
        i += 1;
    }
    let raw_url = url_val.ok_or_else(|| "missing --url value".to_string())?;
    let token = tok_val
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "missing --token value".to_string())?;
    let target = normalize_target(raw_url)?;
    Ok(MultiRepoRunnerEntry {
        repo_full_name: target,
        registration_token: Some(token.to_string()),
        count,
        runner_name: None,
    })
}

fn normalize_target(raw: &str) -> Result<String, String> {
    let cleaned = raw
        .trim()
        .trim_matches('"')
        .trim_matches('\'')
        .strip_prefix("https://github.com/")
        .or_else(|| raw.trim().strip_prefix("http://github.com/"))
        .unwrap_or_else(|| raw.trim())
        .trim_end_matches(".git")
        .trim_matches('/');
    validate_owner_repo(cleaned).map_err(|e| e.to_string())
}

fn parse_count_hint(raw: &str) -> Result<usize, String> {
    let clean = raw
        .trim()
        .trim_matches(|c| matches!(c, '(' | ')'))
        .trim_start_matches(['x', 'X']);
    let n: usize = clean
        .parse()
        .map_err(|_| format!("invalid count '{raw}' (expected 1..=16)"))?;
    if n == 0 || n > 16 {
        return Err(format!("count {n} out of range (expected 1..=16)"));
    }
    Ok(n)
}

fn default_slug_for_target(target: &str) -> String {
    let seg = target.rsplit('/').next().unwrap_or(target);
    let slug: String = seg
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .take(40)
        .collect();
    if slug.is_empty() {
        "colab-runner".to_string()
    } else {
        slug
    }
}

impl ColabCronService {
    /// Launches multiple GitHub Actions self-hosted runners across multiple personal repos / orgs
    /// in a single request, round-robining and automatically failing over across all enabled
    /// logged-in Colab accounts when an account hits HTTP 412 / 503 / capacity limits.
    ///
    /// # Errors
    /// Returns `DomainError` if total count exceeds 32 or any entry fails validation/launch.
    pub fn launch_github_runner_multi(
        &self,
        entries: &[MultiRepoRunnerEntry],
        base_spec: &GitHubRunnerSpec,
        auto_provision: bool,
    ) -> Result<GitHubRunnerBatchResult, DomainError> {
        let total: usize = entries.iter().map(|e| e.count.max(1)).sum();
        if total == 0 || total > MAX_MULTI_TOTAL_RUNNERS {
            return Err(DomainError::Validation(format!(
                "total multi-repo runners must be between 1 and {MAX_MULTI_TOTAL_RUNNERS}"
            )));
        }
        let account_pool =
            self.eligible_headless_account_pool(base_spec.account_id.as_deref(), true)?;

        let mut launched = Vec::with_capacity(total);
        let mut exhausted = HashSet::new();
        let mut global_idx = 0usize;
        for entry in entries {
            let repo = validate_owner_repo(&entry.repo_full_name)?;
            let base = entry
                .runner_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map_or_else(|| default_slug_for_target(&repo), str::to_string);
            let count = entry.count.max(1);
            for local_idx in 0..count {
                let assigned_acct = account_pool
                    .get(global_idx % account_pool.len().max(1))
                    .cloned();
                let spec = GitHubRunnerSpec {
                    repo_full_name: repo.clone(),
                    runner_name: format!("{base}-{}", local_idx + 1),
                    labels: base_spec.labels.clone(),
                    ephemeral: base_spec.ephemeral,
                    gpu: base_spec.gpu.clone(),
                    account_id: assigned_acct,
                    github_secret_name: base_spec.github_secret_name.clone(),
                    registration_token: entry.registration_token.clone(),
                };
                let res = if auto_provision && !account_pool.is_empty() {
                    self.launch_batch_slot_with_failover(
                        &spec,
                        &account_pool,
                        &mut exhausted,
                        global_idx,
                    )?
                } else {
                    self.launch_github_runner_for_exact_account(&spec, auto_provision)?
                };
                launched.push(res);
                global_idx += 1;
            }
        }

        let dispatched = launched
            .iter()
            .filter(|l| l.dispatched_task_id.is_some())
            .count();
        let summary_message = format!(
            "Prepared {} runner(s) across {} repo/org target(s) ({dispatched} auto-dispatched).",
            launched.len(),
            entries.len()
        );
        Ok(GitHubRunnerBatchResult {
            repo_full_name: format!("{} targets", entries.len()),
            count: launched.len(),
            launched,
            summary_message,
        })
    }
}
