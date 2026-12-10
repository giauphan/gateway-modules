//! Multi-Account Google Colab Login and Colab API Runtime Provisioning Use Cases.

use crate::domain::{AccountId, ColabAccount, ColabAccountSummary, DomainError, GpuType};
use crate::ports::ColabRuntimeInfo;
use crate::service::ColabCronService;

impl ColabCronService {
    /// Registers or updates a logged-in Google Colab account (`OAuthToken` or `ColabCliProfile`).
    ///
    /// Preserves `cooldown_until`, `last_verified_at`, verified `subscription_tier` (unless explicitly
    /// overridden), `active_runtime_names`, and GPU runtime session tracking on existing accounts.
    ///
    /// # Errors
    /// Returns `DomainError` if validation or persistence fails.
    pub fn upsert_colab_account(
        &self,
        mut account: ColabAccount,
    ) -> Result<ColabAccountSummary, DomainError> {
        let now = self.now();
        let (summary, snapshot) = {
            let mut guard = self
                .state
                .write()
                .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
            account.updated_at = now;

            if let Some(existing) = guard.colab_accounts.iter_mut().find(|a| a.id == account.id) {
                merge_existing_account_state(&mut account, existing);
                account.validate()?;
                *existing = account.clone();
            } else {
                if account.subscription_tier.trim().is_empty() {
                    account.subscription_tier = "free".to_string();
                }
                account.sync_gpu_session_count();
                account.validate()?;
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

    pub(crate) fn get_colab_account_cloned(
        &self,
        raw_id: &str,
    ) -> Result<ColabAccount, DomainError> {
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
                let is_gpu = rt.classify_is_gpu().unwrap_or_else(|| !target_gpu.is_cpu());
                let snapshot = {
                    let mut guard = self
                        .state
                        .write()
                        .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
                    if let Some(acc) = guard.colab_accounts.iter_mut().find(|a| a.id == account.id)
                    {
                        acc.record_runtime_provisioned(rt.name.clone(), is_gpu);
                        acc.cooldown_until = None;
                        acc.updated_at = now;
                    }
                    guard.to_snapshot()
                };
                self.persist_snapshot(&snapshot)?;
                Ok(rt)
            }
            Err(e) => {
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

    /// Lists active Colab runtimes for `raw_account_id` and resyncs GPU/CPU session counters.
    ///
    /// # Errors
    /// Returns `DomainError` if account is missing or API call fails.
    pub fn list_account_runtimes(
        &self,
        raw_account_id: &str,
    ) -> Result<Vec<ColabRuntimeInfo>, DomainError> {
        let account = self.get_colab_account_cloned(raw_account_id)?;
        let runtimes = self.colab_api.list_runtimes(&account)?;
        let classified: Vec<(String, Option<bool>)> = runtimes
            .iter()
            .map(|r| (r.name.clone(), r.classify_is_gpu()))
            .collect();
        let now = self.now();
        let snapshot = {
            let mut guard = self
                .state
                .write()
                .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
            if let Some(acc) = guard.colab_accounts.iter_mut().find(|a| a.id == account.id) {
                acc.resync_active_runtimes(&classified);
                acc.updated_at = now;
            }
            guard.to_snapshot()
        };
        self.persist_snapshot(&snapshot)?;
        Ok(runtimes)
    }

    /// Deletes a Colab runtime for `raw_account_id` and updates active GPU/CPU session counts.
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
                acc.record_runtime_deleted(runtime_name);
                acc.updated_at = now;
            }
            guard.to_snapshot()
        };
        self.persist_snapshot(&snapshot)
    }
}

fn merge_existing_account_state(incoming: &mut ColabAccount, existing: &ColabAccount) {
    if incoming
        .access_token
        .as_deref()
        .is_none_or(|s| s.trim().is_empty())
    {
        incoming.access_token.clone_from(&existing.access_token);
    }
    if incoming
        .refresh_token
        .as_deref()
        .is_none_or(|s| s.trim().is_empty())
    {
        incoming.refresh_token.clone_from(&existing.refresh_token);
    }
    if incoming
        .email
        .as_deref()
        .is_none_or(|s| s.trim().is_empty())
    {
        incoming.email.clone_from(&existing.email);
    }
    incoming.created_at = existing.created_at;

    let had_new_verify_ts = incoming.last_verified_at.is_some();
    if incoming.cooldown_until.is_none() {
        incoming.cooldown_until = existing.cooldown_until;
    }
    if incoming.last_verified_at.is_none() {
        incoming.last_verified_at = existing.last_verified_at;
    }

    let raw_tier = incoming.subscription_tier.trim();
    let existing_tier = existing.subscription_tier.trim();
    let is_placeholder =
        raw_tier.is_empty() || matches!(raw_tier, "oauth_verified" | "cli_imported");
    let is_default_free_over_verified = raw_tier.eq_ignore_ascii_case("free")
        && !had_new_verify_ts
        && existing.last_verified_at.is_some()
        && !existing_tier.is_empty()
        && !existing_tier.eq_ignore_ascii_case("free");

    if (is_placeholder || is_default_free_over_verified) && !existing_tier.is_empty() {
        incoming
            .subscription_tier
            .clone_from(&existing.subscription_tier);
    } else if raw_tier.is_empty() {
        incoming.subscription_tier = "free".to_string();
    }

    if incoming.active_runtime_names.is_empty() {
        incoming
            .active_runtime_names
            .clone_from(&existing.active_runtime_names);
    }
    if incoming.active_gpu_runtime_names.is_empty() {
        incoming
            .active_gpu_runtime_names
            .clone_from(&existing.active_gpu_runtime_names);
    }
    if incoming.active_gpu_runtime_names.is_empty()
        && incoming.active_gpu_sessions == 0
        && existing.active_gpu_sessions > 0
        && !incoming.active_runtime_names.is_empty()
    {
        incoming.active_gpu_sessions = existing.active_gpu_sessions;
    } else {
        incoming.sync_gpu_session_count();
    }
}
