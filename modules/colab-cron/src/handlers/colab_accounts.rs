//! Interface Adapters: Multi-Account Colab Login, Runtime Provisioning, and GitHub Repo Link Handlers.

use crate::domain::{
    AccountId, ColabAccount, ColabAuthMode, DomainError, GitHubRepoLink, GitHubRepoLinkId, GpuType,
    PipelineId, SecretName,
};
use crate::rpc::{domain_error_resp, extract_request_body, make_error_resp, make_json_resp};
use crate::service::ColabCronService;
use serde_json::{json, Value};

pub fn handle_upsert_account(req: &Value, service: &ColabCronService) -> Value {
    let body = match extract_request_body(req) {
        Ok(b) => b,
        Err(e) => return make_error_resp(400, &e),
    };
    match upsert_account_from_json(&body, service) {
        Ok(acc) => make_json_resp(200, &json!({ "status": "ok", "account": acc })),
        Err(e) => domain_error_resp(&e),
    }
}

/// Parsed credential fields extracted from a raw token string, `Bearer <token>`, or `credentials.json`.
struct ParsedTokenInput {
    access_token: Option<String>,
    refresh_token: Option<String>,
    email: Option<String>,
}

fn clean_bearer_token(raw: &str) -> Option<String> {
    let mut s = raw.trim().trim_matches('"').trim_matches('\'').trim();
    if let Some(rest) = s
        .get(..14)
        .filter(|p| p.eq_ignore_ascii_case("authorization:"))
        .and_then(|_| s.get(14..))
    {
        s = rest.trim();
    }
    if let Some(rest) = s
        .get(..7)
        .filter(|p| p.eq_ignore_ascii_case("bearer "))
        .and_then(|_| s.get(7..))
    {
        s = rest.trim();
    }
    let clean = s.trim_matches('"').trim_matches('\'').trim();
    (!clean.is_empty()).then(|| clean.to_string())
}

fn parse_token_or_credentials(raw: &str) -> ParsedTokenInput {
    let trimmed = raw.trim();
    if trimmed.starts_with('{') {
        if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
            let access_token = val
                .get("access_token")
                .or_else(|| val.get("token"))
                .and_then(Value::as_str)
                .and_then(clean_bearer_token);
            let refresh_token = val
                .get("refresh_token")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let email = val
                .get("email")
                .or_else(|| val.get("account"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            return ParsedTokenInput {
                access_token,
                refresh_token,
                email,
            };
        }
    }
    ParsedTokenInput {
        access_token: clean_bearer_token(trimmed),
        refresh_token: None,
        email: None,
    }
}

fn derive_account_id(
    email: Option<&str>,
    colab_profile: Option<&str>,
) -> Result<AccountId, DomainError> {
    let seed = email
        .and_then(|e| e.split('@').next())
        .or(colab_profile)
        .unwrap_or("");
    let mut slug: String = seed
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    while slug.contains("..") {
        slug = slug.replace("..", ".");
    }
    let trimmed_slug = slug.trim_matches(|c| c == '.' || c == '-');
    if !trimmed_slug.is_empty() {
        let bounded: String = trimmed_slug.chars().take(64).collect();
        return AccountId::parse(bounded);
    }
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    AccountId::parse(format!("acct-{ts}"))
}

/// Parses JSON payload and registers/updates a logged-in Google Colab account.
///
/// Accepts raw tokens, `Bearer <token>` strings, or pasted `credentials.json` payloads,
/// and auto-derives `id` from email/profile/timestamp when omitted or blank.
///
/// # Errors
/// Returns `DomainError` if validation or persistence fails.
pub fn upsert_account_from_json(
    body: &Value,
    service: &ColabCronService,
) -> Result<crate::domain::ColabAccountSummary, DomainError> {
    let raw_token_field = body
        .get("access_token")
        .or_else(|| body.get("credentials_json"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let parsed_tok = parse_token_or_credentials(raw_token_field);

    let email = body
        .get("email")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or(parsed_tok.email);
    let raw_profile = body
        .get("colab_profile")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let id = match body.get("id").and_then(Value::as_str).map(str::trim) {
        Some(explicit) if !explicit.is_empty() => AccountId::parse(explicit)?,
        _ => derive_account_id(email.as_deref(), raw_profile)?,
    };

    let colab_profile = raw_profile
        .map(str::to_string)
        .or_else(|| email.clone())
        .unwrap_or_else(|| id.as_str().to_string());
    let auth_mode = match body.get("auth_mode").and_then(Value::as_str) {
        Some("colab_cli_profile") => ColabAuthMode::ColabCliProfile,
        _ => ColabAuthMode::OAuthToken,
    };
    let access_token = parsed_tok.access_token;
    let refresh_token = body
        .get("refresh_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or(parsed_tok.refresh_token);
    let subscription_tier = body
        .get("subscription_tier")
        .and_then(Value::as_str)
        .map_or("", str::trim)
        .to_string();
    let preferred_gpu = body
        .get("preferred_gpu")
        .and_then(Value::as_str)
        .map_or(GpuType::T4, GpuType::parse_lossy);
    let high_ram = body
        .get("high_ram")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let background_execution = body
        .get("background_execution")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let compute_units = body.get("compute_units").and_then(Value::as_f64);
    let enabled = body.get("enabled").and_then(Value::as_bool).unwrap_or(true);

    service.upsert_colab_account(ColabAccount {
        id,
        email,
        colab_profile,
        auth_mode,
        access_token,
        refresh_token,
        subscription_tier,
        preferred_gpu,
        high_ram,
        background_execution,
        compute_units,
        active_gpu_sessions: 0,
        active_gpu_runtime_names: Vec::new(),
        enabled,
        cooldown_until: None,
        active_runtime_names: Vec::new(),
        last_verified_at: None,
        created_at: 0,
        updated_at: 0,
    })
}

pub fn handle_list_accounts(service: &ColabCronService) -> Value {
    match service.list_colab_accounts() {
        Ok(accounts) => make_json_resp(
            200,
            &json!({ "count": accounts.len(), "accounts": accounts }),
        ),
        Err(e) => domain_error_resp(&e),
    }
}

pub fn handle_delete_account(req: &Value, service: &ColabCronService) -> Value {
    let body = match extract_request_body(req) {
        Ok(b) => b,
        Err(e) => return make_error_resp(400, &e),
    };
    let id = body
        .get("account_id")
        .or_else(|| body.get("id"))
        .and_then(Value::as_str)
        .unwrap_or("");
    match service.delete_colab_account(id) {
        Ok(()) => make_json_resp(200, &json!({ "status": "deleted", "account_id": id })),
        Err(e) => domain_error_resp(&e),
    }
}

pub fn handle_verify_account(req: &Value, service: &ColabCronService) -> Value {
    let body = match extract_request_body(req) {
        Ok(b) => b,
        Err(e) => return make_error_resp(400, &e),
    };
    let id = body
        .get("account_id")
        .or_else(|| body.get("id"))
        .and_then(Value::as_str)
        .unwrap_or("");
    match service.verify_colab_account(id) {
        Ok(acc) => make_json_resp(200, &json!({ "status": "verified", "account": acc })),
        Err(e) => domain_error_resp(&e),
    }
}

pub fn handle_provision_runtime(req: &Value, service: &ColabCronService) -> Value {
    let body = match extract_request_body(req) {
        Ok(b) => b,
        Err(e) => return make_error_resp(400, &e),
    };
    let account_id = body.get("account_id").and_then(Value::as_str).unwrap_or("");
    let gpu = body
        .get("gpu_type")
        .and_then(Value::as_str)
        .map(GpuType::parse_lossy);
    match service.provision_runtime_for_account(account_id, gpu) {
        Ok(rt) => make_json_resp(200, &json!({ "status": "provisioned", "runtime": rt })),
        Err(e) => domain_error_resp(&e),
    }
}

pub fn handle_list_account_runtimes(req: &Value, service: &ColabCronService) -> Value {
    let body = match extract_request_body(req) {
        Ok(b) => b,
        Err(e) => return make_error_resp(400, &e),
    };
    let account_id = body.get("account_id").and_then(Value::as_str).unwrap_or("");
    match service.list_account_runtimes(account_id) {
        Ok(runtimes) => make_json_resp(
            200,
            &json!({ "count": runtimes.len(), "runtimes": runtimes }),
        ),
        Err(e) => domain_error_resp(&e),
    }
}

pub fn handle_delete_account_runtime(req: &Value, service: &ColabCronService) -> Value {
    let body = match extract_request_body(req) {
        Ok(b) => b,
        Err(e) => return make_error_resp(400, &e),
    };
    let account_id = body.get("account_id").and_then(Value::as_str).unwrap_or("");
    let runtime_name = body
        .get("runtime_name")
        .and_then(Value::as_str)
        .unwrap_or("");
    match service.delete_account_runtime(account_id, runtime_name) {
        Ok(()) => make_json_resp(
            200,
            &json!({ "status": "deleted", "runtime_name": runtime_name }),
        ),
        Err(e) => domain_error_resp(&e),
    }
}

pub fn handle_upsert_github_link(req: &Value, service: &ColabCronService) -> Value {
    let body = match extract_request_body(req) {
        Ok(b) => b,
        Err(e) => return make_error_resp(400, &e),
    };
    match upsert_github_link_from_json(&body, service) {
        Ok(link) => make_json_resp(200, &json!({ "status": "ok", "github_link": link })),
        Err(e) => domain_error_resp(&e),
    }
}

/// Parses JSON payload and creates/updates a GitHub repo <-> Colab account link.
///
/// # Errors
/// Returns `DomainError` if validation or persistence fails.
pub fn upsert_github_link_from_json(
    body: &Value,
    service: &ColabCronService,
) -> Result<GitHubRepoLink, DomainError> {
    let id = GitHubRepoLinkId::parse(
        body.get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| DomainError::Validation("missing 'id'".to_string()))?,
    )?;
    let repo_full_name = body
        .get("repo_full_name")
        .and_then(Value::as_str)
        .ok_or_else(|| DomainError::Validation("missing 'repo_full_name'".to_string()))?
        .to_string();
    let repo_url = body
        .get("repo_url")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let pipeline_id = PipelineId::parse(
        body.get("pipeline_id")
            .and_then(Value::as_str)
            .ok_or_else(|| DomainError::Validation("missing 'pipeline_id'".to_string()))?,
    )?;
    let raw_accounts = body
        .get("colab_account_ids")
        .and_then(Value::as_array)
        .ok_or_else(|| DomainError::Validation("missing 'colab_account_ids' array".to_string()))?;
    let mut colab_account_ids = Vec::with_capacity(raw_accounts.len());
    for item in raw_accounts {
        if let Some(s) = item.as_str() {
            colab_account_ids.push(AccountId::parse(s)?);
        }
    }
    let branch_filter = body
        .get("branch_filter")
        .and_then(Value::as_str)
        .unwrap_or("*")
        .to_string();
    let auto_provision_runtime = body
        .get("auto_provision_runtime")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let preferred_gpu = body
        .get("preferred_gpu")
        .and_then(Value::as_str)
        .map_or(GpuType::T4, GpuType::parse_lossy);
    let webhook_secret_name = body
        .get("webhook_secret_name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(SecretName::parse)
        .transpose()?;
    let enabled = body.get("enabled").and_then(Value::as_bool).unwrap_or(true);

    service.upsert_github_link(GitHubRepoLink {
        id,
        repo_full_name,
        repo_url,
        pipeline_id,
        colab_account_ids,
        branch_filter,
        auto_provision_runtime,
        preferred_gpu,
        webhook_secret_name,
        enabled,
        created_at: 0,
        updated_at: 0,
    })
}

pub fn handle_list_github_links(service: &ColabCronService) -> Value {
    match service.list_github_links() {
        Ok(links) => make_json_resp(200, &json!({ "count": links.len(), "github_links": links })),
        Err(e) => domain_error_resp(&e),
    }
}

pub fn handle_delete_github_link(req: &Value, service: &ColabCronService) -> Value {
    let body = match extract_request_body(req) {
        Ok(b) => b,
        Err(e) => return make_error_resp(400, &e),
    };
    let id = body
        .get("link_id")
        .or_else(|| body.get("id"))
        .and_then(Value::as_str)
        .unwrap_or("");
    match service.delete_github_link(id) {
        Ok(()) => make_json_resp(200, &json!({ "status": "deleted", "link_id": id })),
        Err(e) => domain_error_resp(&e),
    }
}
