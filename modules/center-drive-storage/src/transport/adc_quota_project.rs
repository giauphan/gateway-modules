//! Two-tier automatic `X-Goog-User-Project` discovery and provisioning for Google ADC tokens:
//! - Fast Path 0: Probe known Drive-enabled quota projects first (`1` GET on token refresh).
//! - Tier 1: Discover active caller-owned GCP projects via `CloudResourceManager` v1 and
//!   automatically enable `drive.googleapis.com` via `ServiceUsage` v1 if not yet enabled.
//! - Tier 2: For `0`-project Gmail accounts or ToS-blocked projects, idempotently grant
//!   `roles/serviceusage.serviceUsageConsumer` on a Drive-enabled sponsor project owned by
//!   another active account in the `center-drive-storage` pool.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use serde_json::{json, Value};

use crate::crypto::sha256_hex;
use crate::transport::oauth::DEFAULT_USERINFO_URL;

pub const DEFAULT_CRM_API_BASE: &str = "https://cloudresourcemanager.googleapis.com/v1";
pub const DEFAULT_SERVICEUSAGE_API_BASE: &str = "https://serviceusage.googleapis.com/v1";
pub const IAM_ROLE_SERVICE_USAGE_CONSUMER: &str = "roles/serviceusage.serviceUsageConsumer";

const MAX_QUOTA_PROJECT_CACHE: usize = 256;
const MAX_KNOWN_WORKING_PROJECTS: usize = 32;
const MAX_CRM_PROBE_CANDIDATES: usize = 12;
const MAX_SELF_ENABLE_CANDIDATES: usize = 3;
const MAX_SPONSOR_PROJECTS_PER_ACCOUNT: usize = 6;
const SELF_ENABLE_POLL_ATTEMPTS: usize = 5;
const IAM_GRANT_POLL_ATTEMPTS: usize = 8;
const DEFAULT_PROPAGATION_DELAY_MS: u64 = 900;

pub type SponsorTokensProvider = Arc<dyn Fn() -> Vec<String> + Send + Sync>;

#[must_use]
pub fn sanitize_quota_project_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let valid = !trimmed.is_empty()
        && trimmed.len() <= 128
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'));
    valid.then(|| trimmed.to_owned())
}

#[must_use]
pub fn sanitize_iam_user_email(raw: &str) -> Option<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if !(3..=254).contains(&trimmed.len()) {
        return None;
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+' | b'@'))
    {
        return None;
    }
    let (local, domain) = trimmed.split_once('@')?;
    let domain_ok = !local.is_empty()
        && !domain.is_empty()
        && !domain.contains('@')
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.');
    domain_ok.then_some(trimmed)
}

#[must_use]
pub fn needs_adc_quota_project(status: u16, body: &str) -> bool {
    status == 403
        && (body.contains("requires a quota project")
            || body.contains("USER_PROJECT_DENIED")
            || body.contains("SERVICE_DISABLED")
            || body.contains("accessNotConfigured")
            || body.contains("has not been used in project")
            || body.contains("caller does not have required permission to use project")
            || body.contains("serviceusage.services.use"))
}

#[derive(Debug, Clone)]
pub struct AdcEndpointConfig {
    pub crm_base_url: String,
    pub serviceusage_base_url: String,
    pub userinfo_url: String,
    pub propagation_delay: Duration,
}

impl Default for AdcEndpointConfig {
    fn default() -> Self {
        Self {
            crm_base_url: DEFAULT_CRM_API_BASE.to_string(),
            serviceusage_base_url: DEFAULT_SERVICEUSAGE_API_BASE.to_string(),
            userinfo_url: DEFAULT_USERINFO_URL.to_string(),
            propagation_delay: Duration::from_millis(DEFAULT_PROPAGATION_DELAY_MS),
        }
    }
}

pub struct AdcQuotaProjectResolver {
    endpoints: AdcEndpointConfig,
    default_quota_project: RwLock<Option<String>>,
    token_quota_projects: Mutex<HashMap<String, String>>,
    known_working_projects: Mutex<Vec<String>>,
    sponsor_tokens_fn: RwLock<Option<SponsorTokensProvider>>,
}

impl AdcQuotaProjectResolver {
    #[must_use]
    pub fn new(crm_base_url: impl Into<String>) -> Self {
        Self::with_endpoints(AdcEndpointConfig {
            crm_base_url: crm_base_url.into(),
            ..AdcEndpointConfig::default()
        })
    }

    #[must_use]
    pub fn with_endpoints(cfg: AdcEndpointConfig) -> Self {
        let normalized = AdcEndpointConfig {
            crm_base_url: cfg.crm_base_url.trim_end_matches('/').to_owned(),
            serviceusage_base_url: cfg.serviceusage_base_url.trim_end_matches('/').to_owned(),
            userinfo_url: cfg.userinfo_url.trim().to_owned(),
            propagation_delay: cfg.propagation_delay,
        };
        Self {
            endpoints: normalized,
            default_quota_project: RwLock::new(None),
            token_quota_projects: Mutex::new(HashMap::new()),
            known_working_projects: Mutex::new(Vec::new()),
            sponsor_tokens_fn: RwLock::new(None),
        }
    }

    pub fn set_default_quota_project(&self, project_id: Option<String>) {
        let cleaned = project_id.as_deref().and_then(sanitize_quota_project_id);
        if let Some(ref proj) = cleaned {
            self.record_working_project(proj);
        }
        if let Ok(mut guard) = self.default_quota_project.write() {
            *guard = cleaned;
        }
        if let Ok(mut map) = self.token_quota_projects.lock() {
            map.clear();
        }
    }

    pub fn set_sponsor_tokens_provider(&self, provider: SponsorTokensProvider) {
        if let Ok(mut guard) = self.sponsor_tokens_fn.write() {
            *guard = Some(provider);
        }
    }

    pub fn resolve_cached(&self, access_token: &str) -> Option<String> {
        let tok_hash = sha256_hex(access_token.as_bytes());
        if let Some(cached) = self
            .token_quota_projects
            .lock()
            .ok()
            .and_then(|map| map.get(&tok_hash).cloned())
        {
            return Some(cached);
        }
        self.configured_default_project()
    }

    pub fn provision_or_discover(
        &self,
        drive_api_base: &str,
        access_token: &str,
    ) -> Option<String> {
        self.invalidate_cached_token(access_token);
        let agent = Self::build_agent();
        let mut probed = Vec::new();

        for proj in self.snapshot_known_projects() {
            if Self::probe_drive_about(&agent, drive_api_base, access_token, &proj) {
                self.cache_token_project(access_token, &proj);
                return Some(proj);
            }
            probed.push(proj);
        }

        let own_projects = self.list_active_crm_projects(&agent, access_token);
        for proj in &own_projects {
            if !probed.contains(proj)
                && Self::probe_drive_about(&agent, drive_api_base, access_token, proj)
            {
                self.record_working_project(proj);
                self.cache_token_project(access_token, proj);
                return Some(proj.clone());
            }
        }

        for proj in own_projects.iter().take(MAX_SELF_ENABLE_CANDIDATES) {
            if self.enable_drive_service(&agent, access_token, proj)
                && self.poll_drive_about(
                    &agent,
                    drive_api_base,
                    access_token,
                    proj,
                    SELF_ENABLE_POLL_ATTEMPTS,
                )
            {
                self.record_working_project(proj);
                self.cache_token_project(access_token, proj);
                return Some(proj.clone());
            }
        }

        self.provision_via_pool_sponsor(&agent, drive_api_base, access_token)
    }

    fn build_agent() -> ureq::Agent {
        let cfg = ureq::Agent::config_builder()
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_connect(Some(Duration::from_secs(10)))
            .timeout_global(Some(Duration::from_secs(20)))
            .build();
        ureq::Agent::new_with_config(cfg)
    }

    fn configured_default_project(&self) -> Option<String> {
        if let Ok(guard) = self.default_quota_project.read() {
            if let Some(ref proj) = *guard {
                return Some(proj.clone());
            }
        }
        std::env::var("CENTER_DRIVE_QUOTA_PROJECT")
            .ok()
            .and_then(|v| sanitize_quota_project_id(&v))
    }

    fn invalidate_cached_token(&self, access_token: &str) {
        let tok_hash = sha256_hex(access_token.as_bytes());
        if let Ok(mut map) = self.token_quota_projects.lock() {
            let _ = map.remove(&tok_hash);
        }
    }

    fn cache_token_project(&self, access_token: &str, project_id: &str) {
        let tok_hash = sha256_hex(access_token.as_bytes());
        if let Ok(mut map) = self.token_quota_projects.lock() {
            if map.len() >= MAX_QUOTA_PROJECT_CACHE {
                map.clear();
            }
            map.insert(tok_hash, project_id.to_owned());
        }
    }

    fn record_working_project(&self, project_id: &str) {
        let Ok(mut list) = self.known_working_projects.lock() else {
            return;
        };
        list.retain(|existing| existing != project_id);
        list.insert(0, project_id.to_owned());
        if list.len() > MAX_KNOWN_WORKING_PROJECTS {
            list.truncate(MAX_KNOWN_WORKING_PROJECTS);
        }
    }

    fn snapshot_known_projects(&self) -> Vec<String> {
        let mut out = self
            .known_working_projects
            .lock()
            .map_or_else(|_| Vec::new(), |list| list.clone());
        if let Some(def) = self.configured_default_project() {
            if !out.contains(&def) {
                out.insert(0, def);
            }
        }
        out
    }

    fn probe_drive_about(
        agent: &ureq::Agent,
        drive_api_base: &str,
        access_token: &str,
        project_id: &str,
    ) -> bool {
        let url = format!(
            "{}/about?fields=user(emailAddress)",
            drive_api_base.trim_end_matches('/')
        );
        agent
            .get(&url)
            .header("authorization", &format!("Bearer {access_token}"))
            .header("x-goog-user-project", project_id)
            .call()
            .is_ok_and(|resp| (200..300).contains(&resp.status().as_u16()))
    }

    fn poll_drive_about(
        &self,
        agent: &ureq::Agent,
        drive_api_base: &str,
        access_token: &str,
        project_id: &str,
        max_attempts: usize,
    ) -> bool {
        let attempts = max_attempts.max(1);
        for idx in 0..attempts {
            if idx > 0 && !self.endpoints.propagation_delay.is_zero() {
                std::thread::sleep(self.endpoints.propagation_delay);
            }
            if Self::probe_drive_about(agent, drive_api_base, access_token, project_id) {
                return true;
            }
        }
        false
    }

    fn list_active_crm_projects(&self, agent: &ureq::Agent, access_token: &str) -> Vec<String> {
        let crm_url = format!(
            "{}/projects?filter=lifecycleState%3AACTIVE&pageSize=25",
            self.endpoints.crm_base_url
        );
        let Ok(mut resp) = agent
            .get(&crm_url)
            .header("authorization", &format!("Bearer {access_token}"))
            .call()
        else {
            return Vec::new();
        };
        if !(200..300).contains(&resp.status().as_u16()) {
            return Vec::new();
        }
        let Ok(body) = resp.body_mut().read_to_string() else {
            return Vec::new();
        };
        let Ok(json) = serde_json::from_str::<Value>(&body) else {
            return Vec::new();
        };
        let Some(projects) = json.get("projects").and_then(Value::as_array) else {
            return Vec::new();
        };
        projects
            .iter()
            .filter(|item| {
                item.get("lifecycleState")
                    .and_then(Value::as_str)
                    .is_none_or(|st| st.eq_ignore_ascii_case("ACTIVE"))
            })
            .filter_map(|item| item.get("projectId").and_then(Value::as_str))
            .filter_map(sanitize_quota_project_id)
            .take(MAX_CRM_PROBE_CANDIDATES)
            .collect()
    }

    fn enable_drive_service(
        &self,
        agent: &ureq::Agent,
        access_token: &str,
        project_id: &str,
    ) -> bool {
        let url = format!(
            "{}/projects/{project_id}/services/drive.googleapis.com:enable",
            self.endpoints.serviceusage_base_url
        );
        let Ok(mut resp) = agent
            .post(&url)
            .header("authorization", &format!("Bearer {access_token}"))
            .header("content-type", "application/json; charset=UTF-8")
            .send("{}")
        else {
            return false;
        };
        let status = resp.status().as_u16();
        if status == 409 {
            return true;
        }
        if !(200..300).contains(&status) {
            return false;
        }
        if let Ok(body) = resp.body_mut().read_to_string() {
            if let Ok(json) = serde_json::from_str::<Value>(&body) {
                if json.get("error").is_some_and(|e| !e.is_null()) {
                    return false;
                }
            }
        }
        true
    }

    fn fetch_verified_email(&self, agent: &ureq::Agent, access_token: &str) -> Option<String> {
        let mut resp = agent
            .get(&self.endpoints.userinfo_url)
            .header("authorization", &format!("Bearer {access_token}"))
            .call()
            .ok()?;
        if !(200..300).contains(&resp.status().as_u16()) {
            return None;
        }
        let body = resp.body_mut().read_to_string().ok()?;
        let json: Value = serde_json::from_str(&body).ok()?;
        if json.get("email_verified").and_then(Value::as_bool) == Some(false) {
            return None;
        }
        json.get("email")
            .and_then(Value::as_str)
            .and_then(sanitize_iam_user_email)
    }

    fn candidate_sponsor_projects(&self, agent: &ureq::Agent, sponsor_token: &str) -> Vec<String> {
        let mut candidates = Vec::new();
        let sponsor_hash = sha256_hex(sponsor_token.as_bytes());
        if let Some(cached) = self
            .token_quota_projects
            .lock()
            .ok()
            .and_then(|map| map.get(&sponsor_hash).cloned())
        {
            candidates.push(cached);
        }
        for proj in self.list_active_crm_projects(agent, sponsor_token) {
            if !candidates.contains(&proj) {
                candidates.push(proj);
            }
        }
        for known in self.snapshot_known_projects() {
            if !candidates.contains(&known) {
                candidates.push(known);
            }
        }
        candidates.truncate(MAX_SPONSOR_PROJECTS_PER_ACCOUNT);
        candidates
    }

    fn provision_via_pool_sponsor(
        &self,
        agent: &ureq::Agent,
        drive_api_base: &str,
        access_token: &str,
    ) -> Option<String> {
        let caller_email = self.fetch_verified_email(agent, access_token)?;
        let provider = self
            .sponsor_tokens_fn
            .read()
            .ok()
            .and_then(|guard| guard.clone())?;
        let sponsor_tokens = provider();
        let caller_hash = sha256_hex(access_token.as_bytes());

        for raw_sponsor in sponsor_tokens {
            let sponsor_tok = raw_sponsor.trim();
            if sponsor_tok.is_empty() || sha256_hex(sponsor_tok.as_bytes()) == caller_hash {
                continue;
            }
            for sponsor_proj in self.candidate_sponsor_projects(agent, sponsor_tok) {
                if !Self::probe_drive_about(agent, drive_api_base, sponsor_tok, &sponsor_proj) {
                    continue;
                }
                self.record_working_project(&sponsor_proj);
                self.cache_token_project(sponsor_tok, &sponsor_proj);
                if self.grant_service_usage_consumer(
                    agent,
                    sponsor_tok,
                    &sponsor_proj,
                    &caller_email,
                ) && self.poll_drive_about(
                    agent,
                    drive_api_base,
                    access_token,
                    &sponsor_proj,
                    IAM_GRANT_POLL_ATTEMPTS,
                ) {
                    self.cache_token_project(access_token, &sponsor_proj);
                    return Some(sponsor_proj);
                }
            }
        }
        None
    }

    fn grant_service_usage_consumer(
        &self,
        agent: &ureq::Agent,
        sponsor_token: &str,
        project_id: &str,
        caller_email: &str,
    ) -> bool {
        let member = format!("user:{caller_email}");
        let get_url = format!(
            "{}/projects/{project_id}:getIamPolicy",
            self.endpoints.crm_base_url
        );
        let set_url = format!(
            "{}/projects/{project_id}:setIamPolicy",
            self.endpoints.crm_base_url
        );
        let get_body = r#"{"options":{"requestedPolicyVersion":3}}"#;

        for _attempt in 0..2 {
            let Ok(mut get_resp) = agent
                .post(&get_url)
                .header("authorization", &format!("Bearer {sponsor_token}"))
                .header("content-type", "application/json; charset=UTF-8")
                .send(get_body)
            else {
                return false;
            };
            if !(200..300).contains(&get_resp.status().as_u16()) {
                return false;
            }
            let Ok(raw_policy) = get_resp.body_mut().read_to_string() else {
                return false;
            };
            let Ok(mut policy) = serde_json::from_str::<Value>(&raw_policy) else {
                return false;
            };
            let Some(already_bound) = upsert_iam_consumer_member(&mut policy, &member) else {
                return false;
            };
            if already_bound {
                return true;
            }
            let set_payload = json!({ "policy": policy }).to_string();
            let Ok(set_resp) = agent
                .post(&set_url)
                .header("authorization", &format!("Bearer {sponsor_token}"))
                .header("content-type", "application/json; charset=UTF-8")
                .send(&set_payload)
            else {
                return false;
            };
            let set_status = set_resp.status().as_u16();
            if (200..300).contains(&set_status) {
                return true;
            }
            if set_status != 409 {
                return false;
            }
        }
        false
    }
}

fn upsert_iam_consumer_member(policy: &mut Value, member: &str) -> Option<bool> {
    let obj = policy.as_object_mut()?;
    if !obj.contains_key("bindings") || obj.get("bindings").is_some_and(Value::is_null) {
        obj.insert("bindings".to_string(), json!([]));
    }
    let bindings = obj.get_mut("bindings")?.as_array_mut()?;
    for binding in bindings.iter_mut() {
        let is_unconditional_consumer = binding.get("role").and_then(Value::as_str)
            == Some(IAM_ROLE_SERVICE_USAGE_CONSUMER)
            && binding.get("condition").is_none();
        if is_unconditional_consumer {
            let b_obj = binding.as_object_mut()?;
            if !b_obj.contains_key("members") || b_obj.get("members").is_some_and(Value::is_null) {
                b_obj.insert("members".to_string(), json!([]));
            }
            let members = b_obj.get_mut("members")?.as_array_mut()?;
            if members.iter().any(|m| m.as_str() == Some(member)) {
                return Some(true);
            }
            members.push(Value::String(member.to_owned()));
            return Some(false);
        }
    }
    bindings.push(json!({
        "role": IAM_ROLE_SERVICE_USAGE_CONSUMER,
        "members": [member],
    }));
    Some(false)
}
