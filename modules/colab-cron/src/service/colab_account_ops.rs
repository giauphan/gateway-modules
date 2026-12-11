//! Multi-Account Google Colab Login, Colab API Provisioning, and GitHub Repo Link Use Cases.

use crate::domain::{
    AccountId, ColabAccount, ColabAccountSummary, DomainError, GitHubRepoLink, GitHubRepoLinkId,
    GpuType, SecretName,
};
use crate::ports::ColabRuntimeInfo;
use crate::service::ColabCronService;

impl ColabCronService {
    /// Registers or updates a logged-in Google Colab account (`OAuthToken` or `ColabCliProfile`).
    ///
    /// # Errors
    /// Returns `DomainError` if validation or persistence fails.
    pub fn upsert_colab_account(
        &self,
        mut account: ColabAccount,
    ) -> Result<ColabAccountSummary, DomainError> {
        account.validate()?;
        let now = self.now();
        let (summary, snapshot) = {
            let mut guard = self
                .state
                .write()
                .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
            account.updated_at = now;
            if let Some(existing) = guard.colab_accounts.iter_mut().find(|a| a.id == account.id) {
                if account
                    .access_token
                    .as_deref()
                    .is_none_or(|s| s.trim().is_empty())
                {
                    account.access_token.clone_from(&existing.access_token);
                }
                if account
                    .refresh_token
                    .as_deref()
                    .is_none_or(|s| s.trim().is_empty())
                {
                    account.refresh_token.clone_from(&existing.refresh_token);
                }
                account.created_at = existing.created_at;
                if account.cooldown_until.is_none() {
                    account.cooldown_until = existing.cooldown_until;
                }
                if account.last_verified_at.is_none() {
                    account.last_verified_at = existing.last_verified_at;
                }
                if account.active_runtime_names.is_empty() {
                    account
                        .active_runtime_names
                        .clone_from(&existing.active_runtime_names);
                    if account.active_gpu_sessions == 0 {
                        account.active_gpu_sessions = existing.active_gpu_sessions;
                    }
                }
                *existing = account.clone();
            } else {
                if account.created_at == 0 {
                    account.created_at = now;
                }
                guard.colab_accounts.push(account.clone());
            }
            (ColabAccountSummary::from(&account), guard.to_snapshot())
        };
        self.persist_snapshot(&snapshot)?;
        Ok(summary)
    }

    /// Lists all configured Google Colab accounts with tokens masked.
    ///
    /// # Errors
    /// Returns `DomainError::Storage` if state lock is poisoned.
    pub fn list_colab_accounts(&self) -> Result<Vec<ColabAccountSummary>, DomainError> {
        let guard = self
            .state
            .read()
            .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
        Ok(guard
            .colab_accounts
            .iter()
            .map(ColabAccountSummary::from)
            .collect())
    }

    /// Deletes a configured Google Colab account.
    ///
    /// # Errors
    /// Returns `DomainError::NotFound` if the account does not exist.
    pub fn delete_colab_account(&self, raw_id: &str) -> Result<(), DomainError> {
        let id = AccountId::parse(raw_id)?;
        let snapshot = {
            let mut guard = self
                .state
                .write()
                .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
            let before = guard.colab_accounts.len();
            guard.colab_accounts.retain(|a| a.id != id);
            if guard.colab_accounts.len() == before {
                return Err(DomainError::NotFound {
                    kind: "colab_account",
                    id: id.to_string(),
                });
            }
            guard.to_snapshot()
        };
        self.persist_snapshot(&snapshot)
    }

    fn get_colab_account_cloned(&self, raw_id: &str) -> Result<ColabAccount, DomainError> {
        let id = AccountId::parse(raw_id)?;
        let guard = self
            .state
            .read()
            .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
        guard
            .colab_accounts
            .iter()
            .find(|a| a.id == id)
            .cloned()
            .ok_or_else(|| DomainError::NotFound {
                kind: "colab_account",
                id: id.to_string(),
            })
    }

    /// Verifies authentication / subscription tier for a Colab account via Colab API or `colab-cli`.
    ///
    /// # Errors
    /// Returns `DomainError` if account is missing, unauthorized, or API fails.
    pub fn verify_colab_account(&self, raw_id: &str) -> Result<ColabAccountSummary, DomainError> {
        let account = self.get_colab_account_cloned(raw_id)?;
        let tier = self.colab_api.check_auth_status(&account)?;
        let now = self.now();
        let (summary, snapshot) = {
            let mut guard = self
                .state
                .write()
                .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
            let acc = guard
                .colab_accounts
                .iter_mut()
                .find(|a| a.id == account.id)
                .ok_or_else(|| DomainError::NotFound {
                    kind: "colab_account",
                    id: account.id.to_string(),
                })?;
            acc.subscription_tier = tier;
            acc.last_verified_at = Some(now);
            acc.cooldown_until = None;
            acc.updated_at = now;
            (ColabAccountSummary::from(&*acc), guard.to_snapshot())
        };
        self.persist_snapshot(&snapshot)?;
        Ok(summary)
    }

    /// Provisions a new Colab runtime for `raw_account_id` via Colab API (`v1beta/runtimes`) or `colab-cli`.
    ///
    /// # Errors
    /// Returns `DomainError` if account is unavailable or provisioning fails.
    pub fn provision_runtime_for_account(
        &self,
        raw_account_id: &str,
        gpu: Option<GpuType>,
    ) -> Result<ColabRuntimeInfo, DomainError> {
        let account = self.get_colab_account_cloned(raw_account_id)?;
        let now = self.now();
        if !account.is_available(now) {
            return Err(DomainError::Conflict(format!(
                "Colab account '{}' is disabled or in cooldown",
                account.id
            )));
        }
        let target_gpu = gpu.unwrap_or_else(|| account.preferred_gpu.clone());
        account.can_provision_session(&target_gpu)?;
        let request_id = uuid::Uuid::new_v4().to_string();

        match self
            .colab_api
            .create_runtime(&account, &target_gpu, &request_id)
        {
            Ok(rt) => {
                let snapshot = {
                    let mut guard = self
                        .state
                        .write()
                        .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
                    if let Some(acc) = guard.colab_accounts.iter_mut().find(|a| a.id == account.id)
                    {
                        if !acc.active_runtime_names.contains(&rt.name) {
                            acc.active_runtime_names.push(rt.name.clone());
                            if !target_gpu.is_cpu() {
                                acc.active_gpu_sessions = acc.active_gpu_sessions.saturating_add(1);
                            }
                        }
                        acc.cooldown_until = None;
                        acc.updated_at = now;
                    }
                    guard.to_snapshot()
                };
                self.persist_snapshot(&snapshot)?;
                Ok(rt)
            }
            Err(e) => {
                // Put account in 5-minute cooldown if quota/API provisioning fails
                let snapshot = {
                    let mut guard = self
                        .state
                        .write()
                        .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
                    if let Some(acc) = guard.colab_accounts.iter_mut().find(|a| a.id == account.id)
                    {
                        acc.cooldown_until = Some(now.saturating_add(300));
                        acc.updated_at = now;
                    }
                    guard.to_snapshot()
                };
                self.persist_snapshot(&snapshot)?;
                Err(e)
            }
        }
    }

    /// Lists active Colab runtimes for `raw_account_id`.
    ///
    /// # Errors
    /// Returns `DomainError` if account is missing or API call fails.
    pub fn list_account_runtimes(
        &self,
        raw_account_id: &str,
    ) -> Result<Vec<ColabRuntimeInfo>, DomainError> {
        let account = self.get_colab_account_cloned(raw_account_id)?;
        let runtimes = self.colab_api.list_runtimes(&account)?;
        let now = self.now();
        let snapshot = {
            let mut guard = self
                .state
                .write()
                .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
            if let Some(acc) = guard.colab_accounts.iter_mut().find(|a| a.id == account.id) {
                acc.active_runtime_names = runtimes.iter().map(|r| r.name.clone()).collect();
                let gpu_count = runtimes
                    .iter()
                    .filter(|r| {
                        r.accelerator
                            .as_deref()
                            .is_some_and(|a| !a.trim().is_empty() && !a.eq_ignore_ascii_case("CPU"))
                    })
                    .count();
                acc.active_gpu_sessions = u32::try_from(gpu_count).unwrap_or(u32::MAX);
                acc.updated_at = now;
            }
            guard.to_snapshot()
        };
        self.persist_snapshot(&snapshot)?;
        Ok(runtimes)
    }

    /// Deletes a Colab runtime for `raw_account_id`.
    ///
    /// # Errors
    /// Returns `DomainError` if account is missing or API delete fails.
    pub fn delete_account_runtime(
        &self,
        raw_account_id: &str,
        runtime_name: &str,
    ) -> Result<(), DomainError> {
        let account = self.get_colab_account_cloned(raw_account_id)?;
        self.colab_api.delete_runtime(&account, runtime_name)?;
        let now = self.now();
        let snapshot = {
            let mut guard = self
                .state
                .write()
                .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
            if let Some(acc) = guard.colab_accounts.iter_mut().find(|a| a.id == account.id) {
                let before = acc.active_runtime_names.len();
                acc.active_runtime_names.retain(|n| n != runtime_name);
                if acc.active_runtime_names.is_empty() {
                    acc.active_gpu_sessions = 0;
                } else if acc.active_runtime_names.len() < before {
                    acc.active_gpu_sessions = acc.active_gpu_sessions.saturating_sub(1);
                }
                acc.updated_at = now;
            }
            guard.to_snapshot()
        };
        self.persist_snapshot(&snapshot)
    }

    /// Creates or updates a link between a GitHub repository (`owner/repo`), a CI pipeline, and logged-in Colab accounts.
    ///
    /// # Errors
    /// Returns `DomainError` if validation fails, referenced pipeline/account is missing, or storage fails.
    pub fn upsert_github_link(
        &self,
        mut link: GitHubRepoLink,
    ) -> Result<GitHubRepoLink, DomainError> {
        link.validate()?;
        let now = self.now();
        let (saved, snapshot) = {
            let mut guard = self
                .state
                .write()
                .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
            if !guard.pipelines.iter().any(|p| p.id == link.pipeline_id) {
                return Err(DomainError::NotFound {
                    kind: "pipeline",
                    id: link.pipeline_id.to_string(),
                });
            }
            for acc_id in &link.colab_account_ids {
                if !guard.colab_accounts.iter().any(|a| &a.id == acc_id) {
                    return Err(DomainError::NotFound {
                        kind: "colab_account",
                        id: acc_id.to_string(),
                    });
                }
            }
            link.updated_at = now;
            if let Some(existing) = guard.github_links.iter_mut().find(|l| l.id == link.id) {
                link.created_at = existing.created_at;
                *existing = link.clone();
            } else {
                if link.created_at == 0 {
                    link.created_at = now;
                }
                guard.github_links.push(link.clone());
            }
            (link, guard.to_snapshot())
        };
        self.persist_snapshot(&snapshot)?;
        Ok(saved)
    }

    /// Lists all configured GitHub self-hosted repo <-> Colab account links.
    ///
    /// # Errors
    /// Returns `DomainError::Storage` if state lock is poisoned.
    pub fn list_github_links(&self) -> Result<Vec<GitHubRepoLink>, DomainError> {
        let guard = self
            .state
            .read()
            .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
        Ok(guard.github_links.clone())
    }

    /// Deletes a GitHub repo link by ID.
    ///
    /// # Errors
    /// Returns `DomainError::NotFound` if the link does not exist.
    pub fn delete_github_link(&self, raw_id: &str) -> Result<(), DomainError> {
        let id = GitHubRepoLinkId::parse(raw_id)?;
        let snapshot = {
            let mut guard = self
                .state
                .write()
                .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
            let before = guard.github_links.len();
            guard.github_links.retain(|l| l.id != id);
            if guard.github_links.len() == before {
                return Err(DomainError::NotFound {
                    kind: "github_link",
                    id: id.to_string(),
                });
            }
            guard.to_snapshot()
        };
        self.persist_snapshot(&snapshot)
    }

    /// Resolves a matching `GitHubRepoLink` for `repo_full_name` (`owner/repo`) and `branch`.
    ///
    /// # Errors
    /// Returns `DomainError::Storage` if state lock is poisoned.
    pub fn resolve_github_link_for_repo(
        &self,
        repo_full_name: &str,
        branch: &str,
    ) -> Result<Option<GitHubRepoLink>, DomainError> {
        let guard = self
            .state
            .read()
            .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
        Ok(guard
            .github_links
            .iter()
            .find(|l| {
                l.enabled
                    && l.repo_full_name.eq_ignore_ascii_case(repo_full_name.trim())
                    && l.matches_branch(branch)
            })
            .cloned())
    }

    /// Looks up a stored secret value by `SecretName` (for internal webhook HMAC verification).
    ///
    /// # Errors
    /// Returns `DomainError::Storage` if state lock is poisoned.
    pub fn get_secret_value(&self, name: &SecretName) -> Result<Option<String>, DomainError> {
        let guard = self
            .state
            .read()
            .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
        Ok(guard
            .secrets
            .iter()
            .find(|s| &s.name == name)
            .map(|s| s.encrypted_or_stored_value.clone()))
    }

    /// Provisions a Colab runtime across the linked accounts (with automatic multi-account failover)
    /// when `link.auto_provision_runtime` is enabled.
    ///
    /// # Errors
    /// Returns `DomainError` if all linked accounts fail to provision.
    pub fn auto_provision_for_github_link(
        &self,
        link: &GitHubRepoLink,
    ) -> Result<Option<(AccountId, ColabRuntimeInfo)>, DomainError> {
        if !link.auto_provision_runtime {
            return Ok(None);
        }
        let mut last_err: Option<DomainError> = None;
        for acc_id in &link.colab_account_ids {
            match self
                .provision_runtime_for_account(acc_id.as_str(), Some(link.preferred_gpu.clone()))
            {
                Ok(rt) => return Ok(Some((acc_id.clone(), rt))),
                Err(e) => last_err = Some(e),
            }
        }
        if let Some(err) = last_err {
            return Err(err);
        }
        Ok(None)
    }
}
