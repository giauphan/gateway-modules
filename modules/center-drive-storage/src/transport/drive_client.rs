//! Google Drive REST API v3 Anti-Corruption Layer (`DriveApiPort`) with 2-tier ADC `X-Goog-User-Project` auto-provisioning.

use std::fmt::Write as _;
use std::io::Read as _;
use std::time::Duration;

use serde_json::{json, Value};
use uuid::Uuid;

use crate::domain::DomainError;
use crate::ports::{DriveApiPort, DriveQuotaInfo, DriveUploadedFile};
use crate::transport::adc_quota_project::{
    needs_adc_quota_project, AdcEndpointConfig, AdcQuotaProjectResolver, SponsorTokensProvider,
};
use crate::transport::oauth::url_encode_component;

pub use crate::transport::adc_quota_project::{
    sanitize_quota_project_id, DEFAULT_CRM_API_BASE, DEFAULT_SERVICEUSAGE_API_BASE,
};

pub const DEFAULT_DRIVE_API_BASE: &str = "https://www.googleapis.com/drive/v3";
pub const DEFAULT_DRIVE_UPLOAD_BASE: &str = "https://www.googleapis.com/upload/drive/v3";
const UNLIMITED_QUOTA_FALLBACK_BYTES: u64 = 10 * 1024 * 1024 * 1024 * 1024;
const FOLDER_MIME_TYPE: &str = "application/vnd.google-apps.folder";

#[must_use]
pub fn escape_drive_query_literal(raw: &str) -> String {
    raw.replace('\\', "\\\\").replace('\'', "\\'")
}

pub fn validate_drive_file_id(drive_file_id: &str) -> Result<&str, DomainError> {
    let trimmed = drive_file_id.trim();
    let valid = !trimmed.is_empty()
        && trimmed.len() <= 256
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if !valid {
        return Err(DomainError::Validation(
            "invalid Google Drive file or folder ID".into(),
        ));
    }
    Ok(trimmed)
}

fn sanitize_mime_type(mime_type: &str) -> Result<&str, DomainError> {
    let trimmed = mime_type.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
        return Err(DomainError::Validation(
            "invalid MIME type for Drive multipart upload".into(),
        ));
    }
    Ok(trimmed)
}

pub struct GoogleDriveV3Client {
    api_base_url: String,
    upload_base_url: String,
    adc: AdcQuotaProjectResolver,
}

impl Default for GoogleDriveV3Client {
    fn default() -> Self {
        Self::new()
    }
}

impl GoogleDriveV3Client {
    #[must_use]
    pub fn new() -> Self {
        Self::with_crm_and_base_urls(
            DEFAULT_DRIVE_API_BASE,
            DEFAULT_DRIVE_UPLOAD_BASE,
            DEFAULT_CRM_API_BASE,
        )
    }

    #[must_use]
    pub fn with_base_urls(api_base: impl Into<String>, upload_base: impl Into<String>) -> Self {
        Self::with_crm_and_base_urls(api_base, upload_base, DEFAULT_CRM_API_BASE)
    }

    #[must_use]
    pub fn with_crm_and_base_urls(
        api_base: impl Into<String>,
        upload_base: impl Into<String>,
        crm_base: impl Into<String>,
    ) -> Self {
        Self {
            api_base_url: api_base.into().trim_end_matches('/').to_owned(),
            upload_base_url: upload_base.into().trim_end_matches('/').to_owned(),
            adc: AdcQuotaProjectResolver::new(crm_base),
        }
    }

    #[must_use]
    pub fn with_adc_endpoints(
        api_base: impl Into<String>,
        upload_base: impl Into<String>,
        adc_cfg: AdcEndpointConfig,
    ) -> Self {
        Self {
            api_base_url: api_base.into().trim_end_matches('/').to_owned(),
            upload_base_url: upload_base.into().trim_end_matches('/').to_owned(),
            adc: AdcQuotaProjectResolver::with_endpoints(adc_cfg),
        }
    }

    fn build_agent() -> ureq::Agent {
        let cfg = ureq::Agent::config_builder()
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_connect(Some(Duration::from_secs(10)))
            .timeout_global(Some(Duration::from_secs(90)))
            .build();
        ureq::Agent::new_with_config(cfg)
    }

    fn execute_with_adc_retry(
        &self,
        access_token: &str,
        context: &str,
        mut send_fn: impl FnMut(Option<&str>) -> Result<ureq::http::Response<ureq::Body>, ureq::Error>,
    ) -> Result<ureq::http::Response<ureq::Body>, DomainError> {
        let initial_proj = self.adc.resolve_cached(access_token);
        let mut resp =
            send_fn(initial_proj.as_deref()).map_err(|e| network_err(context, &e.to_string()))?;
        let status = resp.status().as_u16();
        if (200..300).contains(&status) || status != 403 {
            return Ok(resp);
        }
        let body = resp.body_mut().read_to_string().unwrap_or_default();
        if needs_adc_quota_project(status, &body) {
            if let Some(discovered) = self
                .adc
                .provision_or_discover(&self.api_base_url, access_token)
            {
                return send_fn(Some(discovered.as_str()))
                    .map_err(|e| network_err(context, &e.to_string()));
            }
        }
        Err(translate_drive_error(status, &body, context))
    }

    fn find_existing_folder(
        &self,
        access_token: &str,
        name: &str,
        parent_drive_id: Option<&str>,
    ) -> Result<Option<String>, DomainError> {
        let escaped = escape_drive_query_literal(name);
        let mut query =
            format!("mimeType='{FOLDER_MIME_TYPE}' and trashed=false and name='{escaped}'");
        if let Some(parent) = parent_drive_id {
            let clean_parent = validate_drive_file_id(parent)?;
            let _ = write!(query, " and '{clean_parent}' in parents");
        }
        let url = format!(
            "{}/files?q={}&fields=files(id,name)&pageSize=1&spaces=drive",
            self.api_base_url,
            url_encode_component(&query),
        );
        let mut resp = self.execute_with_adc_retry(access_token, "drive.find_folder", |proj| {
            let req = Self::build_agent()
                .get(&url)
                .header("authorization", &format!("Bearer {access_token}"));
            match proj {
                Some(p) => req.header("x-goog-user-project", p).call(),
                None => req.call(),
            }
        })?;
        let json = read_checked_json(&mut resp, "drive.find_folder")?;
        Ok(json
            .get("files")
            .and_then(Value::as_array)
            .and_then(|files| files.first())
            .and_then(|f| f.get("id"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned))
    }

    fn create_folder(
        &self,
        access_token: &str,
        name: &str,
        parent_drive_id: Option<&str>,
    ) -> Result<String, DomainError> {
        let mut payload = json!({ "name": name, "mimeType": FOLDER_MIME_TYPE });
        if let Some(parent) = parent_drive_id {
            payload["parents"] = json!([validate_drive_file_id(parent)?]);
        }
        let body_str = payload.to_string();
        let url = format!("{}/files?fields=id", self.api_base_url);
        let mut resp =
            self.execute_with_adc_retry(access_token, "drive.create_folder", |proj| {
                let req = Self::build_agent()
                    .post(&url)
                    .header("authorization", &format!("Bearer {access_token}"))
                    .header("content-type", "application/json; charset=UTF-8");
                match proj {
                    Some(p) => req.header("x-goog-user-project", p).send(&body_str),
                    None => req.send(&body_str),
                }
            })?;
        let json = read_checked_json(&mut resp, "drive.create_folder")?;
        require_id(&json, "drive.create_folder")
    }
}

impl DriveApiPort for GoogleDriveV3Client {
    fn set_default_quota_project(&self, project_id: Option<String>) {
        self.adc.set_default_quota_project(project_id);
    }

    fn set_sponsor_tokens_provider(&self, provider: SponsorTokensProvider) {
        self.adc.set_sponsor_tokens_provider(provider);
    }

    fn fetch_about_quota(&self, access_token: &str) -> Result<DriveQuotaInfo, DomainError> {
        let url = format!(
            "{}/about?fields=user(emailAddress,displayName),storageQuota(limit,usage,usageInDrive,usageInDriveTrash)",
            self.api_base_url
        );
        let mut resp = self.execute_with_adc_retry(access_token, "drive.about_quota", |proj| {
            let req = Self::build_agent()
                .get(&url)
                .header("authorization", &format!("Bearer {access_token}"));
            match proj {
                Some(p) => req.header("x-goog-user-project", p).call(),
                None => req.call(),
            }
        })?;
        let json = read_checked_json(&mut resp, "drive.about_quota")?;
        let user = json.get("user");
        let quota = json.get("storageQuota");
        Ok(DriveQuotaInfo {
            email: user
                .and_then(|u| u.get("emailAddress"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            display_name: user
                .and_then(|u| u.get("displayName"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            limit_bytes: parse_u64_field(quota, "limit").unwrap_or(UNLIMITED_QUOTA_FALLBACK_BYTES),
            usage_bytes: parse_u64_field(quota, "usage").unwrap_or(0),
            trash_bytes: parse_u64_field(quota, "usageInDriveTrash").unwrap_or(0),
        })
    }

    fn ensure_folder(
        &self,
        access_token: &str,
        name: &str,
        parent_drive_id: Option<&str>,
    ) -> Result<String, DomainError> {
        if let Some(id) = self.find_existing_folder(access_token, name, parent_drive_id)? {
            return Ok(id);
        }
        self.create_folder(access_token, name, parent_drive_id)
    }

    fn upload_file(
        &self,
        access_token: &str,
        parent_drive_id: &str,
        file_name: &str,
        mime_type: &str,
        bytes: &[u8],
    ) -> Result<DriveUploadedFile, DomainError> {
        let parent_id = validate_drive_file_id(parent_drive_id)?;
        let safe_mime = sanitize_mime_type(mime_type)?;
        let boundary = format!("cds-{}", Uuid::new_v4().simple());
        let body = build_multipart_related_body(&boundary, file_name, parent_id, safe_mime, bytes);
        let url = format!(
            "{}/files?uploadType=multipart&fields=id,name,mimeType,size,webViewLink,webContentLink",
            self.upload_base_url
        );
        let ct_hdr = format!("multipart/related; boundary={boundary}");
        let mut resp = self.execute_with_adc_retry(access_token, "drive.upload_file", |proj| {
            let req = Self::build_agent()
                .post(&url)
                .header("authorization", &format!("Bearer {access_token}"))
                .header("content-type", &ct_hdr);
            match proj {
                Some(p) => req.header("x-goog-user-project", p).send(&body[..]),
                None => req.send(&body[..]),
            }
        })?;
        let json = read_checked_json(&mut resp, "drive.upload_file")?;
        Ok(DriveUploadedFile {
            drive_file_id: require_id(&json, "drive.upload_file")?,
            name: json
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or(file_name)
                .to_owned(),
            mime_type: json
                .get("mimeType")
                .and_then(Value::as_str)
                .unwrap_or(safe_mime)
                .to_owned(),
            size_bytes: parse_u64_field(Some(&json), "size").unwrap_or(bytes.len() as u64),
            web_view_link: json
                .get("webViewLink")
                .and_then(Value::as_str)
                .map(str::to_owned),
            web_content_link: json
                .get("webContentLink")
                .and_then(Value::as_str)
                .map(str::to_owned),
        })
    }

    fn download_file(
        &self,
        access_token: &str,
        drive_file_id: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, DomainError> {
        let id = validate_drive_file_id(drive_file_id)?;
        let url = format!("{}/files/{id}?alt=media", self.api_base_url);
        let mut resp =
            self.execute_with_adc_retry(access_token, "drive.download_file", |proj| {
                let req = Self::build_agent()
                    .get(&url)
                    .header("authorization", &format!("Bearer {access_token}"));
                match proj {
                    Some(p) => req.header("x-goog-user-project", p).call(),
                    None => req.call(),
                }
            })?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            let body = resp.body_mut().read_to_string().unwrap_or_default();
            return Err(translate_drive_error(status, &body, "drive.download_file"));
        }
        let mut buf = Vec::new();
        resp.into_body()
            .into_reader()
            .take((max_bytes as u64).saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|e| network_err("drive.download_file", &e.to_string()))?;
        if buf.len() > max_bytes {
            return Err(DomainError::PayloadTooLarge(format!(
                "downloaded Drive file exceeds max_bytes limit ({max_bytes})"
            )));
        }
        Ok(buf)
    }

    fn delete_file(&self, access_token: &str, drive_file_id: &str) -> Result<(), DomainError> {
        let id = validate_drive_file_id(drive_file_id)?;
        let url = format!("{}/files/{id}", self.api_base_url);
        let mut resp = self.execute_with_adc_retry(access_token, "drive.delete_file", |proj| {
            let req = Self::build_agent()
                .delete(&url)
                .header("authorization", &format!("Bearer {access_token}"));
            match proj {
                Some(p) => req.header("x-goog-user-project", p).call(),
                None => req.call(),
            }
        })?;
        let status = resp.status().as_u16();
        if (200..300).contains(&status) || status == 404 {
            return Ok(());
        }
        let body = resp.body_mut().read_to_string().unwrap_or_default();
        Err(translate_drive_error(status, &body, "drive.delete_file"))
    }
}

fn build_multipart_related_body(
    boundary: &str,
    file_name: &str,
    parent_id: &str,
    mime_type: &str,
    bytes: &[u8],
) -> Vec<u8> {
    let meta = json!({
        "name": file_name,
        "parents": [parent_id],
    })
    .to_string();
    let mut out = Vec::with_capacity(meta.len() + bytes.len() + 256);
    out.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
    out.extend_from_slice(b"Content-Type: application/json; charset=UTF-8\r\n\r\n");
    out.extend_from_slice(meta.as_bytes());
    out.extend_from_slice(format!("\r\n--{boundary}\r\n").as_bytes());
    out.extend_from_slice(format!("Content-Type: {mime_type}\r\n\r\n").as_bytes());
    out.extend_from_slice(bytes);
    out.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    out
}

fn read_checked_json(
    resp: &mut ureq::http::Response<ureq::Body>,
    context: &str,
) -> Result<Value, DomainError> {
    let status = resp.status().as_u16();
    let body = resp
        .body_mut()
        .read_to_string()
        .map_err(|e| network_err(context, &format!("read response failed: {e}")))?;
    if !(200..300).contains(&status) {
        return Err(translate_drive_error(status, &body, context));
    }
    serde_json::from_str(&body)
        .map_err(|_| network_err(context, "invalid JSON from Google Drive API"))
}

fn require_id(json: &Value, context: &str) -> Result<String, DomainError> {
    json.get("id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| network_err(context, "Google Drive response missing 'id'"))
}

fn parse_u64_field(node: Option<&Value>, key: &str) -> Option<u64> {
    let val = node?.get(key)?;
    val.as_u64()
        .or_else(|| val.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
}

fn network_err(context: &str, detail: &str) -> DomainError {
    DomainError::Upstream {
        status: 502,
        retryable: true,
        quota_exceeded: false,
        auth_expired: false,
        message: format!("{context}: {detail}"),
    }
}

fn translate_drive_error(status: u16, body: &str, context: &str) -> DomainError {
    if status == 404 {
        return DomainError::NotFound {
            kind: "drive_resource",
            id: context.to_string(),
        };
    }
    let reason = extract_drive_error_reason(body);
    let quota_exceeded = status == 507
        || matches!(
            reason.as_str(),
            "storageQuotaExceeded"
                | "teamDriveFileLimitExceeded"
                | "numChildrenInNonRootLimitExceeded"
        );
    let auth_expired = status == 401 || reason == "authError";
    let retryable = quota_exceeded
        || status == 429
        || (500..=599).contains(&status)
        || matches!(
            reason.as_str(),
            "rateLimitExceeded" | "userRateLimitExceeded" | "backendError"
        );
    let detail = if needs_adc_quota_project(status, body) {
        format!("{reason}: ADC quota project missing or drive.googleapis.com disabled")
    } else {
        reason
    };
    DomainError::Upstream {
        status,
        retryable,
        quota_exceeded,
        auth_expired,
        message: format!("{context}: Google Drive HTTP {status} ({detail})"),
    }
}

fn extract_drive_error_reason(body: &str) -> String {
    let Ok(json) = serde_json::from_str::<Value>(body) else {
        return "drive_http_error".to_string();
    };
    json.get("error")
        .and_then(|e| e.get("errors"))
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|item| item.get("reason"))
        .and_then(Value::as_str)
        .or_else(|| {
            json.get("error")
                .and_then(|e| e.get("status"))
                .and_then(Value::as_str)
        })
        .unwrap_or("drive_http_error")
        .to_string()
}
