//! GitHub Self-Hosted Repository <-> Google Colab Account Link Use Cases.

use crate::domain::{AccountId, DomainError, GitHubRepoLink, GitHubRepoLinkId, SecretName};
use crate::ports::ColabRuntimeInfo;
use crate::service::ColabCronService;

impl ColabCronService {
    /// Creates or updates a link between a GitHub repository (`owner/repo`), a CI pipeline, and logged-in Colab accounts.
    ///
    /// # Errors
    /// Returns `DomainError` if validation fails, referenced pipeline/account is missing, or storage fails.
    pub fn upsert_github_link(
        &self,
        mut link: GitHubRepoLink,
    ) -> Result<GitHubRepoLink, DomainError> {
        let now = self.now();
        let (saved, snapshot) = {
            let mut guard = self
                .state
                .write()
                .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
            link.validate(guard.config.allow_private_endpoints)?;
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

    /// Lists all enabled `GitHubRepoLink`s matching `repo_full_name` (`owner/repo`), regardless of branch filter.
    ///
    /// # Errors
    /// Returns `DomainError::Storage` if state lock is poisoned.
    pub fn find_github_links_for_repo(
        &self,
        repo_full_name: &str,
    ) -> Result<Vec<GitHubRepoLink>, DomainError> {
        let guard = self
            .state
            .read()
            .map_err(|_| DomainError::Storage("state lock poisoned".to_string()))?;
        let needle = repo_full_name.trim();
        Ok(guard
            .github_links
            .iter()
            .filter(|l| l.enabled && l.repo_full_name.eq_ignore_ascii_case(needle))
            .cloned()
            .collect())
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
