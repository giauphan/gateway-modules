//! Application Layer: 1-Click GitHub Actions Self-Hosted Runner (`runs-on: self-hosted`) on Google Colab.

use crate::domain::{
    ColabAccount, CreateTaskInput, DomainError, GpuType, SecretName, MAX_TARGET_RUNNERS,
};
use crate::ports::{ColabRuntimeInfo, GitHubActionsRunnerInfo, GitHubRegistrationToken};
use crate::service::gh_runner_keepalive::{is_account_exhausted_error, is_colab_503_or_tos_error};
use crate::service::gh_runner_templates::{
    build_colab_cell_snippet, build_detached_runner_python, build_runner_bash_script,
    build_runner_notebook, gpu_label, sanitize_labels, sanitize_runner_token,
    validate_registration_token,
};
use crate::service::ColabCronService;
use crate::transport::github_actions::validate_owner_repo;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::HashSet;

pub(crate) const HEADLESS_503_COOLDOWN_SECS: u64 = 300;
pub(crate) const HEADLESS_412_COOLDOWN_SECS: u64 = 180;

type OAuthClientPair = Option<(String, String)>;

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

    /// Builds an ordered list of enabled Google Colab account IDs for headless runner allocation.
    ///
    /// - Places `preferred_account_id` first whenever it is fresh (not in active cooldown), while
    ///   still appending all remaining fresh accounts so HTTP 412 / 503 / multi-runner batches
    ///   automatically spill over onto the next account.
    /// - Places fresh accounts ahead of cooled accounts; includes cooled accounts at the tail only
    ///   when `include_cooled_fallback` is true.
    pub(crate) fn eligible_headless_account_pool(
        &self,
        preferred_account_id: Option<&str>,
        include_cooled_fallback: bool,
    ) -> Result<Vec<String>, DomainError> {
        self.sync_from_storage();
        let now = self.now();
        let guard = self
            .state
            .read()
            .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;

        let has_any_token_acct = guard.colab_accounts.iter().any(|a| {
            a.enabled
                && a.access_token
                    .as_deref()
                    .is_some_and(|t| !t.trim().is_empty())
        });

        let mut fresh: Vec<(bool, usize, usize, String)> = Vec::new();
        let mut cooled: Vec<(u64, usize, usize, String)> = Vec::new();
        for (idx, a) in guard.colab_accounts.iter().enumerate() {
            if !a.enabled {
                continue;
            }
            let has_tok = a
                .access_token
                .as_deref()
                .is_some_and(|t| !t.trim().is_empty());
            if has_any_token_acct && !has_tok {
                continue;
            }
            let active_len = self.effective_account_runtime_names(a).len();
            if let Some(until) = a.cooldown_until.filter(|u| *u > now) {
                cooled.push((until, active_len, idx, a.id.as_str().to_string()));
            } else {
                let is_full = active_len >= a.effective_session_policy().max_sessions as usize;
                fresh.push((is_full, active_len, idx, a.id.as_str().to_string()));
            }
        }
        fresh.sort_by_key(|(is_full, active, idx, _)| (*is_full, *active, *idx));
        cooled.sort_by_key(|(until, active, idx, _)| (*until, *active, *idx));

        let fresh_ids: Vec<String> = fresh.into_iter().map(|(_, _, _, id)| id).collect();
        let cooled_ids: Vec<String> = cooled.into_iter().map(|(_, _, _, id)| id).collect();
        let pref_opt = preferred_account_id
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let mut out: Vec<String> = Vec::with_capacity(fresh_ids.len() + cooled_ids.len() + 1);
        let push_unique = |vec: &mut Vec<String>, id: String| {
            if !vec.iter().any(|existing| existing == &id) {
                vec.push(id);
            }
        };

        if let Some(pref) = pref_opt {
            let pref_is_fresh = fresh_ids.iter().any(|id| id == pref);
            let pref_is_cooled = cooled_ids.iter().any(|id| id == pref);
            let pref_exists_in_state = guard.colab_accounts.iter().any(|a| a.id.as_str() == pref);
            if pref_is_fresh || (pref_exists_in_state && !pref_is_cooled) {
                push_unique(&mut out, pref.to_string());
            }
            for id in fresh_ids {
                push_unique(&mut out, id);
            }
            if include_cooled_fallback {
                if pref_is_cooled {
                    push_unique(&mut out, pref.to_string());
                }
                for id in cooled_ids {
                    push_unique(&mut out, id);
                }
            }
        } else {
            for id in fresh_ids {
                push_unique(&mut out, id);
            }
            if include_cooled_fallback {
                for id in cooled_ids {
                    push_unique(&mut out, id);
                }
            }
        }
        Ok(out)
    }

    /// 1-click launch: obtains a short-lived GitHub Actions registration token, optionally
    /// provisions a Colab runtime on `spec.account_id` (automatically failing over to the next
    /// eligible logged-in Colab account on HTTP 412 / 503 / cooldown), dispatches a runner boot
    /// task if an eligible Colab pull-worker is online, and always returns the `.ipynb` bundle.
    ///
    /// # Errors
    /// Returns `DomainError` if validation, PAT lookup, or GitHub registration-token API fails.
    pub fn launch_github_runner_on_colab(
        &self,
        spec: &GitHubRunnerSpec,
        auto_provision: bool,
    ) -> Result<GitHubRunnerLaunchResult, DomainError> {
        self.launch_github_runner_with_failover_opt(spec, auto_provision, true)
    }

    /// Internal single-account variant used by outer batch / keep-alive failover loops that manage
    /// `exhausted_accounts` and round-robin indices directly without nested `O(N^2)` retries.
    pub(crate) fn launch_github_runner_for_exact_account(
        &self,
        spec: &GitHubRunnerSpec,
        auto_provision: bool,
    ) -> Result<GitHubRunnerLaunchResult, DomainError> {
        self.launch_github_runner_with_failover_opt(spec, auto_provision, false)
    }

    fn launch_github_runner_with_failover_opt(
        &self,
        spec: &GitHubRunnerSpec,
        auto_provision: bool,
        allow_account_failover: bool,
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

        // Check if an online Colab pull-worker is already connected
        let has_online_worker = self.list_workers().is_ok_and(|ws| {
            ws.iter().any(|w| {
                matches!(
                    w.status,
                    crate::domain::WorkerStatus::Online | crate::domain::WorkerStatus::Busy
                )
            })
        });

        // Only invoke legacy v1beta runtime provisioning when dispatching to an online pull-worker.
        // Consumer Google Colab accounts boot directly via headless `google-colab-cli`; calling
        // legacy v1beta `create_runtime` on them fails and poisons `cooldown_until` for 5 minutes.
        let mut provisioned_runtime = None;
        let mut provision_note = String::new();
        if auto_provision && has_online_worker {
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

        let mut dispatched_task_id = None;
        let status_message = if has_online_worker {
            let task_id = self.dispatch_runner_to_online_worker(spec, &bundle, &reg.token)?;
            dispatched_task_id = Some(task_id.clone());
            format!(
                "{provision_note}Dispatched GitHub Actions runner '{}' (task {task_id}) to your online Colab worker!",
                bundle.runner_name
            )
        } else if auto_provision {
            match self.try_headless_colab_runner_boot(
                spec,
                &bundle,
                &reg.token,
                allow_account_failover,
            ) {
                Ok((acct_id, exec_summary)) => {
                    dispatched_task_id = Some(format!("colab-session:{}", bundle.runner_name));
                    format!(
                        "Booted Colab session '{}' on '{}' via colab-cli ({exec_summary}) — runner will appear Active/Idle on GitHub in ~20-30s!",
                        bundle.runner_name, acct_id
                    )
                }
                Err(boot_err) => {
                    format!(
                        "{provision_note}Headless Colab boot skipped ({boot_err}). Registration token ready (expires {}). Download the .ipynb or copy the Colab cell below to boot '{}' on Google Colab.",
                        reg.expires_at, bundle.runner_name
                    )
                }
            }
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

    fn dispatch_runner_to_online_worker(
        &self,
        spec: &GitHubRunnerSpec,
        bundle: &GitHubRunnerBundle,
        reg_token: &str,
    ) -> Result<String, DomainError> {
        let cmd = format!(
            "GITHUB_RUNNER_TOKEN='{}' bash -c '{}'",
            reg_token.replace('\'', "'\"'\"'"),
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
        Ok(dispatched.id.as_str().to_string())
    }

    fn resolve_headless_candidate_accounts(
        &self,
        explicit_account_id: Option<&str>,
        allow_account_failover: bool,
    ) -> Result<(Vec<ColabAccount>, OAuthClientPair), DomainError> {
        let pool_ids = if allow_account_failover {
            self.eligible_headless_account_pool(explicit_account_id, true)?
        } else if let Some(needle) = explicit_account_id.map(str::trim).filter(|s| !s.is_empty()) {
            self.sync_from_storage();
            vec![needle.to_string()]
        } else {
            self.eligible_headless_account_pool(None, true)?
                .into_iter()
                .take(1)
                .collect()
        };

        let guard = self
            .state
            .read()
            .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
        let accounts: Vec<ColabAccount> = pool_ids
            .iter()
            .filter_map(|id| {
                guard
                    .colab_accounts
                    .iter()
                    .find(|a| {
                        a.id.as_str() == id
                            && a.access_token
                                .as_deref()
                                .is_some_and(|t| !t.trim().is_empty())
                    })
                    .cloned()
            })
            .collect();
        if accounts.is_empty() {
            return Err(DomainError::Validation(
                "no enabled Google Colab account with OAuth token logged in".to_string(),
            ));
        }
        let pair = guard
            .config
            .oauth_client_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|cid| {
                (
                    cid.to_string(),
                    guard
                        .config
                        .oauth_client_secret
                        .as_deref()
                        .unwrap_or("")
                        .to_string(),
                )
            });
        Ok((accounts, pair))
    }

    /// Attempts to boot a headless Google Colab session (`colab new` + `colab exec`) for the
    /// preferred account (or least-loaded account), failing over across remaining logged-in
    /// accounts when `allow_account_failover` is true and an account hits HTTP 412 / 503 / `ToS`.
    fn try_headless_colab_runner_boot(
        &self,
        spec: &GitHubRunnerSpec,
        bundle: &GitHubRunnerBundle,
        reg_token: &str,
        allow_account_failover: bool,
    ) -> Result<(String, String), DomainError> {
        let (candidates, oauth_pair) = self.resolve_headless_candidate_accounts(
            spec.account_id.as_deref(),
            allow_account_failover,
        )?;
        let boot_py = build_detached_runner_python(&bundle.runner_script, reg_token);
        let oauth_ref = oauth_pair
            .as_ref()
            .map(|(cid, csec)| (cid.as_str(), csec.as_str()));

        let total_candidates = candidates.len();
        let mut last_err: Option<DomainError> = None;
        for (idx, account) in candidates.into_iter().enumerate() {
            let exec_res = self.colab_api.execute_script_on_session(
                &account,
                &bundle.runner_name,
                &spec.gpu,
                &boot_py,
                oauth_ref,
            );
            // Always sync back any refreshed OAuth access_token written by `colab-cli` or orphan
            // reclaimer into ClusterState/SQLite so sessions stay alive across 60-minute expiries (`BUG-5`).
            self.sync_refreshed_account_token(&account);
            match exec_res {
                Ok(exec_out) => {
                    self.record_headless_session_and_slot(
                        account.id.as_str(),
                        &spec.repo_full_name,
                        &bundle.runner_name,
                        !spec.gpu.is_cpu(),
                    );
                    return Ok((account.id.as_str().to_string(), exec_out));
                }
                Err(err) => {
                    self.sync_account_tracked_sessions(&account);
                    let err_text = err.to_string();
                    let can_failover_err = if is_colab_503_or_tos_error(&err_text) {
                        self.record_headless_account_cooldown(
                            account.id.as_str(),
                            HEADLESS_503_COOLDOWN_SECS,
                        );
                        true
                    } else if is_account_exhausted_error(&err_text) {
                        self.record_headless_account_cooldown(
                            account.id.as_str(),
                            HEADLESS_412_COOLDOWN_SECS,
                        );
                        true
                    } else {
                        matches!(err, DomainError::Unauthorized(_))
                    };
                    last_err = Some(err);
                    if !allow_account_failover || !can_failover_err || idx + 1 >= total_candidates {
                        break;
                    }
                }
            }
        }
        Err(last_err.unwrap_or_else(|| {
            DomainError::Validation(
                "no enabled Google Colab account with OAuth token logged in".to_string(),
            )
        }))
    }

    pub(crate) fn record_headless_account_cooldown(&self, account_id: &str, duration_secs: u64) {
        let now = self.now();
        let until = now.saturating_add(duration_secs);
        if let Err(e) = self.sync_mutate_and_persist(|state| {
            if let Some(acct) = state
                .colab_accounts
                .iter_mut()
                .find(|a| a.id.as_str() == account_id)
            {
                let should_update = acct.cooldown_until.is_none_or(|cur| cur < until);
                if should_update {
                    acct.cooldown_until = Some(until);
                    acct.updated_at = now;
                    return Ok(((), true));
                }
            }
            Ok(((), false))
        }) {
            eprintln!(
                "colab-cron: warning: failed to set headless cooldown on '{account_id}': {e}"
            );
        }
    }

    fn record_headless_session_and_slot(
        &self,
        account_id: &str,
        repo_full_name: &str,
        runner_name: &str,
        is_gpu: bool,
    ) {
        let now = self.now();
        if let Err(e) = self.sync_mutate_and_persist(|state| {
            let mut changed = false;
            for acct in &mut state.colab_accounts {
                if acct.id.as_str() == account_id {
                    acct.record_runtime_provisioned(runner_name.to_string(), is_gpu);
                    if acct.cooldown_until.is_some_and(|u| u <= now) {
                        acct.cooldown_until = None;
                    }
                    acct.updated_at = now;
                    changed = true;
                } else if acct
                    .active_runtime_names
                    .iter()
                    .any(|n| n.eq_ignore_ascii_case(runner_name))
                {
                    acct.record_runtime_deleted(runner_name);
                    acct.updated_at = now;
                    changed = true;
                }
            }
            for target in &mut state.saved_runner_targets {
                if target.repo_full_name.eq_ignore_ascii_case(repo_full_name) {
                    target
                        .slot_accounts
                        .insert(runner_name.to_string(), account_id.to_string());
                    changed = true;
                }
            }
            Ok(((), changed))
        }) {
            eprintln!(
                "colab-cron: warning: failed to record headless session '{runner_name}' on '{account_id}': {e}"
            );
        }
    }

    pub(crate) fn sync_refreshed_account_token(&self, account: &ColabAccount) {
        let Some(fresh_token) = self.colab_api.read_refreshed_access_token(account) else {
            return;
        };
        let now = self.now();
        let target_id = account.id.clone();
        let expected_access = account.access_token.clone();
        let expected_refresh = account.refresh_token.clone();
        if let Err(e) = self.sync_mutate_and_persist(|state| {
            if let Some(acct) = state.colab_accounts.iter_mut().find(|a| a.id == target_id) {
                // CAS guard: only update if no concurrent re-login replaced credentials meanwhile.
                if acct.access_token == expected_access
                    && acct.refresh_token == expected_refresh
                    && acct.access_token.as_deref() != Some(fresh_token.as_str())
                {
                    acct.access_token = Some(fresh_token);
                    acct.updated_at = now;
                    return Ok(((), true));
                }
            }
            Ok(((), false))
        }) {
            eprintln!(
                "colab-cron: warning: failed to persist refreshed OAuth token for '{}': {e}",
                account.id
            );
        }
    }

    pub(crate) fn launch_batch_slot_with_failover(
        &self,
        base_spec: &GitHubRunnerSpec,
        account_pool: &[String],
        exhausted: &mut HashSet<String>,
        start_idx: usize,
    ) -> Result<GitHubRunnerLaunchResult, DomainError> {
        if account_pool.is_empty() {
            return self.launch_github_runner_for_exact_account(base_spec, true);
        }
        let len = account_pool.len();
        let mut last_res: Option<GitHubRunnerLaunchResult> = None;
        for offset in 0..len {
            let acct_id = &account_pool[(start_idx + offset) % len];
            if exhausted.contains(acct_id) {
                continue;
            }
            let mut attempt = base_spec.clone();
            attempt.account_id = Some(acct_id.clone());
            let res = self.launch_github_runner_for_exact_account(&attempt, true)?;
            if res.dispatched_task_id.is_some() {
                return Ok(res);
            }
            if is_account_exhausted_error(&res.status_message) {
                exhausted.insert(acct_id.clone());
                last_res = Some(res);
                continue;
            }
            return Ok(res);
        }
        if let Some(res) = last_res {
            return Ok(res);
        }
        let mut skipped = self.launch_github_runner_for_exact_account(base_spec, false)?;
        skipped.status_message = format!(
            "Headless Colab boot skipped (Colab VM capacity reached across accounts (HTTP 412 Allocation refused)). Registration token ready (expires {}). Download the .ipynb or copy the Colab cell below to boot '{}' on Google Colab.",
            skipped.token_expires_at, skipped.runner_name
        );
        Ok(skipped)
    }

    /// Launches `count` (`1..=32`) uniquely named GitHub Actions self-hosted runners in one click,
    /// trying `spec.account_id` first (if provided) and automatically failing over / round-robining
    /// across all remaining enabled logged-in Colab accounts.
    ///
    /// # Errors
    /// Returns `DomainError` if `count` is out of range, validation fails, or token lookup fails.
    pub fn launch_github_runner_batch(
        &self,
        spec: &GitHubRunnerSpec,
        count: usize,
        auto_provision: bool,
    ) -> Result<GitHubRunnerBatchResult, DomainError> {
        if count == 0 || count > MAX_TARGET_RUNNERS {
            return Err(DomainError::Validation(format!(
                "count must be between 1 and {MAX_TARGET_RUNNERS}"
            )));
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
        let account_pool = self.eligible_headless_account_pool(spec.account_id.as_deref(), true)?;
        let base_name = sanitize_runner_token(
            &spec.runner_name,
            &format!("colab-{}", gpu_label(&spec.gpu).to_ascii_lowercase()),
        )?;
        let mut launched = Vec::with_capacity(count);
        let mut exhausted = HashSet::new();
        for idx in 0..count {
            let mut item_spec = spec.clone();
            item_spec.repo_full_name.clone_from(&repo);
            let suffix = format!("-{}", idx + 1);
            let max_prefix = 64usize.saturating_sub(suffix.len());
            let prefix = base_name
                .get(..max_prefix)
                .unwrap_or(&base_name)
                .trim_end_matches('-');
            item_spec.runner_name = format!("{prefix}{suffix}");
            item_spec.registration_token = Some(reg.token.clone());
            let res = if auto_provision && !account_pool.is_empty() {
                self.launch_batch_slot_with_failover(
                    &item_spec,
                    &account_pool,
                    &mut exhausted,
                    idx,
                )?
            } else {
                item_spec.account_id = account_pool.get(idx % account_pool.len().max(1)).cloned();
                self.launch_github_runner_for_exact_account(&item_spec, auto_provision)?
            };
            launched.push(res);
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
