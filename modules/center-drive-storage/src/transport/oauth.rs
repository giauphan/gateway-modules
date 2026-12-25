//! Google `OAuth2` PKCE, token exchange/refresh, and local `rclone` / CLI profile discovery.

use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ring::digest::{digest, SHA256};
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::Value;

use crate::domain::DomainError;
use crate::ports::{OAuthPort, OAuthTokenBundle};

pub const GOOGLE_AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
pub const DEFAULT_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
pub const DEFAULT_USERINFO_URL: &str = "https://www.googleapis.com/oauth2/v2/userinfo";
pub const REMOTE_OOB_REDIRECT_URI: &str =
    "https://sdk.cloud.google.com/applicationdefaultauthcode.html";
pub const GOOGLE_CLOUD_SDK_CLIENT_PREFIX: &str = "764086051850-";
pub const DRIVE_OAUTH_SCOPES: &str =
    "openid https://www.googleapis.com/auth/userinfo.profile https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/drive.file";
pub const ADC_DRIVE_OAUTH_SCOPES: &str =
    "openid https://www.googleapis.com/auth/userinfo.profile https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/cloud-platform https://www.googleapis.com/auth/drive.file";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredOAuthClient {
    pub client_id: String,
    pub client_secret: Option<String>,
    pub source: &'static str,
    pub supports_remote_redirect: bool,
}

#[must_use]
pub fn oauth_scopes_for_client(client_id: &str) -> &'static str {
    if client_id.trim().starts_with(GOOGLE_CLOUD_SDK_CLIENT_PREFIX) {
        ADC_DRIVE_OAUTH_SCOPES
    } else {
        DRIVE_OAUTH_SCOPES
    }
}

pub fn generate_pkce_and_state() -> Result<(String, String, String), DomainError> {
    let rng = SystemRandom::new();
    let mut verifier_bytes = [0u8; 32];
    rng.fill(&mut verifier_bytes)
        .map_err(|_| DomainError::Storage("failed to generate PKCE verifier entropy".into()))?;
    let mut state_bytes = [0u8; 24];
    rng.fill(&mut state_bytes)
        .map_err(|_| DomainError::Storage("failed to generate OAuth state entropy".into()))?;
    let verifier = URL_SAFE_NO_PAD.encode(verifier_bytes);
    let challenge = URL_SAFE_NO_PAD.encode(digest(&SHA256, verifier.as_bytes()).as_ref());
    Ok((verifier, challenge, URL_SAFE_NO_PAD.encode(state_bytes)))
}

pub fn url_encode_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

pub fn build_google_authorize_url(
    client_id: &str,
    redirect_uri: &str,
    state: &str,
    code_challenge: &str,
    use_remote_token_usage: bool,
) -> String {
    let scopes = oauth_scopes_for_client(client_id);
    let mut url = format!(
        "{GOOGLE_AUTH_URL}?client_id={}&redirect_uri={}&response_type=code&scope={}&access_type=offline&prompt=consent%20select_account&state={}&code_challenge={}&code_challenge_method=S256",
        url_encode_component(client_id),
        url_encode_component(redirect_uri),
        url_encode_component(scopes),
        url_encode_component(state),
        url_encode_component(code_challenge),
    );
    if use_remote_token_usage {
        url.push_str("&token_usage=remote");
    }
    url
}

pub fn discover_local_oauth_client() -> Option<DiscoveredOAuthClient> {
    for (var, source) in [
        ("CENTER_DRIVE_OAUTH_CONFIG", "env:CENTER_DRIVE_OAUTH_CONFIG"),
        ("COLAB_CLI_OAUTH_CONFIG", "env:COLAB_CLI_OAUTH_CONFIG"),
    ] {
        if let Ok(path) = std::env::var(var) {
            if let Some(found) = load_oauth_client_json(Path::new(path.trim()), source) {
                return Some(found);
            }
        }
    }
    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(exe_dir) = exe_path.parent() {
            if let Some(found) = load_oauth_client_json(
                &exe_dir.join("oauth_config.json"),
                "file:./oauth_config.json",
            ) {
                return Some(found);
            }
            if let Some(found) = load_oauth_client_json(
                &exe_dir.join("../colab-cron/oauth_config.json"),
                "file:../colab-cron/oauth_config.json",
            ) {
                return Some(found);
            }
        }
    }
    for (path, source) in [
        ("./oauth_config.json", "file:./oauth_config.json"),
        (
            "../colab-cron/oauth_config.json",
            "file:../colab-cron/oauth_config.json",
        ),
    ] {
        if let Some(found) = load_oauth_client_json(Path::new(path), source) {
            return Some(found);
        }
    }
    let home = std::env::var_os("HOME")?;
    let cfg = PathBuf::from(home).join(".config/colab-cli/oauth_config.json");
    load_oauth_client_json(&cfg, "file:~/.config/colab-cli/oauth_config.json")
}

fn load_oauth_client_json(path: &Path, source: &'static str) -> Option<DiscoveredOAuthClient> {
    let json: Value = serde_json::from_str(&fs::read_to_string(path).ok()?).ok()?;
    let node = json
        .get("installed")
        .or_else(|| json.get("web"))
        .unwrap_or(&json);
    let client_id = non_empty_str(node.get("client_id"))?;
    let client_secret = non_empty_str(node.get("client_secret"));
    let has_remote_uri = node
        .get("redirect_uris")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter().filter_map(Value::as_str).any(|uri| {
                uri.contains("sdk.cloud.google.com")
                    || uri.contains("applicationdefaultauthcode")
                    || uri.contains("urn:ietf:wg:oauth:2.0:oob")
            })
        });
    let supports_remote_redirect =
        has_remote_uri || client_id.starts_with(GOOGLE_CLOUD_SDK_CLIENT_PREFIX);
    Some(DiscoveredOAuthClient {
        client_id,
        client_secret,
        source,
        supports_remote_redirect,
    })
}

pub struct LiveGoogleOAuthClient {
    token_url: String,
    userinfo_url: String,
    profiles_dir: Option<PathBuf>,
}

impl LiveGoogleOAuthClient {
    pub fn new(
        token_url: Option<String>,
        userinfo_url: Option<String>,
        profiles_dir: Option<PathBuf>,
    ) -> Self {
        Self {
            token_url: token_url
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| DEFAULT_TOKEN_URL.to_owned()),
            userinfo_url: userinfo_url
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| DEFAULT_USERINFO_URL.to_owned()),
            profiles_dir,
        }
    }

    fn build_agent() -> ureq::Agent {
        let cfg = ureq::Agent::config_builder()
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_connect(Some(Duration::from_secs(5)))
            .timeout_global(Some(Duration::from_secs(15)))
            .build();
        ureq::Agent::new_with_config(cfg)
    }

    fn post_token_form(
        &self,
        form_body: &str,
    ) -> Result<(String, Option<String>, Option<u64>), DomainError> {
        let mut resp = Self::build_agent()
            .post(&self.token_url)
            .header("content-type", "application/x-www-form-urlencoded")
            .send(form_body)
            .map_err(|e| {
                upstream_err(502, true, false, format!("OAuth token request failed: {e}"))
            })?;
        let status = resp.status().as_u16();
        let body = resp.body_mut().read_to_string().map_err(|_| {
            upstream_err(
                502,
                false,
                false,
                "failed to read OAuth token response".into(),
            )
        })?;
        if !(200..300).contains(&status) {
            return Err(translate_oauth_error(status, &body));
        }
        let json: Value = serde_json::from_str(&body)
            .map_err(|_| upstream_err(502, false, false, "invalid OAuth token JSON".into()))?;
        let access_token = non_empty_str(json.get("access_token")).ok_or_else(|| {
            DomainError::Unauthorized("OAuth response missing access_token".into())
        })?;
        let refresh_token = non_empty_str(json.get("refresh_token"));
        let expires_in = json.get("expires_in").and_then(Value::as_u64);
        Ok((access_token, refresh_token, expires_in))
    }

    fn fetch_userinfo(&self, access_token: &str) -> (Option<String>, Option<String>) {
        let Ok(mut resp) = Self::build_agent()
            .get(&self.userinfo_url)
            .header("authorization", &format!("Bearer {access_token}"))
            .call()
        else {
            return (None, None);
        };
        if !(200..300).contains(&resp.status().as_u16()) {
            return (None, None);
        }
        let Ok(body) = resp.body_mut().read_to_string() else {
            return (None, None);
        };
        let Ok(json) = serde_json::from_str::<Value>(&body) else {
            return (None, None);
        };
        (
            non_empty_str(json.get("email")),
            non_empty_str(json.get("name")),
        )
    }

    fn candidate_profile_dirs(&self) -> Vec<PathBuf> {
        if let Some(ref dir) = self.profiles_dir {
            return vec![dir.clone()];
        }
        let mut dirs = Vec::new();
        if let Ok(env_dir) = std::env::var("CENTER_DRIVE_PROFILES_DIR") {
            let trimmed = env_dir.trim();
            if !trimmed.is_empty() {
                dirs.push(PathBuf::from(trimmed));
            }
        }
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
            dirs.push(home.join(".config/center-drive-storage/profiles"));
            dirs.push(home.join(".config/colab-cli/profiles"));
        }
        dirs
    }
}

impl OAuthPort for LiveGoogleOAuthClient {
    fn exchange_code(
        &self,
        client_id: &str,
        client_secret: Option<&str>,
        code: &str,
        code_verifier: &str,
        redirect_uri: &str,
    ) -> Result<OAuthTokenBundle, DomainError> {
        let mut form = format!(
            "grant_type=authorization_code&code={}&client_id={}&redirect_uri={}&code_verifier={}",
            url_encode_component(code),
            url_encode_component(client_id),
            url_encode_component(redirect_uri),
            url_encode_component(code_verifier),
        );
        if let Some(sec) = client_secret.filter(|s| !s.trim().is_empty()) {
            form.push_str("&client_secret=");
            form.push_str(&url_encode_component(sec));
        }
        let (access_token, refresh_token, expires_in_secs) = self.post_token_form(&form)?;
        let (email, display_name) = self.fetch_userinfo(&access_token);
        Ok(OAuthTokenBundle {
            access_token,
            refresh_token,
            expires_in_secs,
            email,
            display_name,
        })
    }

    fn refresh_access_token(
        &self,
        client_id: &str,
        client_secret: Option<&str>,
        refresh_token: &str,
    ) -> Result<OAuthTokenBundle, DomainError> {
        let mut form = format!(
            "grant_type=refresh_token&refresh_token={}&client_id={}",
            url_encode_component(refresh_token),
            url_encode_component(client_id),
        );
        if let Some(sec) = client_secret.filter(|s| !s.trim().is_empty()) {
            form.push_str("&client_secret=");
            form.push_str(&url_encode_component(sec));
        }
        let (access_token, rotated, expires_in_secs) = self.post_token_form(&form)?;
        Ok(OAuthTokenBundle {
            access_token,
            refresh_token: rotated,
            expires_in_secs,
            email: None,
            display_name: None,
        })
    }

    fn scan_local_profiles(&self) -> Result<Vec<(String, OAuthTokenBundle)>, DomainError> {
        let mut profiles = Vec::new();
        for dir in self.candidate_profile_dirs() {
            if dir.is_dir() {
                scan_profile_directory(&dir, &mut profiles);
            }
        }
        if self.profiles_dir.is_none() {
            if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
                let rclone_path = home.join(".config/rclone/rclone.conf");
                if let Ok(content) = fs::read_to_string(&rclone_path) {
                    profiles.extend(parse_rclone_conf(&content));
                }
            }
        }
        Ok(profiles)
    }
}

pub fn parse_rclone_conf(content: &str) -> Vec<(String, OAuthTokenBundle)> {
    let mut out = Vec::new();
    let mut section: Option<String> = None;
    let mut ty = String::new();
    let mut tok = String::new();

    let flush = |sec: &Option<String>,
                 ty_s: &str,
                 tok_s: &str,
                 acc: &mut Vec<(String, OAuthTokenBundle)>| {
        let Some(name) = sec.as_deref() else { return };
        if ty_s.trim() != "drive" || tok_s.trim().is_empty() {
            return;
        }
        if let Ok(json) = serde_json::from_str::<Value>(tok_s.trim()) {
            let access = non_empty_str(json.get("access_token")).unwrap_or_default();
            let refresh = non_empty_str(json.get("refresh_token"));
            if !access.is_empty() || refresh.is_some() {
                acc.push((
                    name.to_owned(),
                    OAuthTokenBundle {
                        access_token: access,
                        refresh_token: refresh,
                        expires_in_secs: None,
                        email: non_empty_str(json.get("email")),
                        display_name: Some(name.to_owned()),
                    },
                ));
            }
        }
    };

    for line in content.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            flush(&section, &ty, &tok, &mut out);
            section = Some(name.trim().to_owned());
            ty.clear();
            tok.clear();
        } else if let Some((k, v)) = line.split_once('=') {
            match k.trim() {
                "type" => v.trim().clone_into(&mut ty),
                "token" => v.trim().clone_into(&mut tok),
                _ => {}
            }
        }
    }
    flush(&section, &ty, &tok, &mut out);
    out
}

fn scan_profile_directory(dir: &Path, out: &mut Vec<(String, OAuthTokenBundle)>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            let label = path
                .file_name()
                .and_then(OsStr::to_str)
                .unwrap_or("profile");
            for file_name in ["token.json", "credentials.json", "auth.json"] {
                if let Some(b) = parse_token_json_file(&path.join(file_name), label) {
                    out.push(b);
                    break;
                }
            }
        } else if path.extension().and_then(OsStr::to_str) == Some("json") {
            let label = path
                .file_stem()
                .and_then(OsStr::to_str)
                .unwrap_or("profile");
            if let Some(b) = parse_token_json_file(&path, label) {
                out.push(b);
            }
        }
    }
}

fn parse_token_json_file(path: &Path, label: &str) -> Option<(String, OAuthTokenBundle)> {
    let json: Value = serde_json::from_str(&fs::read_to_string(path).ok()?).ok()?;
    let access_token =
        non_empty_str(json.get("access_token").or_else(|| json.get("token"))).unwrap_or_default();
    let refresh_token = non_empty_str(json.get("refresh_token"));
    if access_token.is_empty() && refresh_token.is_none() {
        return None;
    }
    Some((
        label.to_owned(),
        OAuthTokenBundle {
            access_token,
            refresh_token,
            expires_in_secs: None,
            email: non_empty_str(json.get("email").or_else(|| json.get("account"))),
            display_name: Some(label.to_owned()),
        },
    ))
}

fn translate_oauth_error(status: u16, body: &str) -> DomainError {
    let code = serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| non_empty_str(v.get("error")))
        .unwrap_or_else(|| "oauth_error".into());
    let retryable = status == 429 || (500..=599).contains(&status);
    let auth_expired = status == 400 || status == 401 || code == "invalid_grant";
    if auth_expired {
        return DomainError::Unauthorized(format!("OAuth HTTP {status}: {code}"));
    }
    upstream_err(
        status,
        retryable,
        false,
        format!("OAuth HTTP {status}: {code}"),
    )
}

fn upstream_err(status: u16, retryable: bool, auth_expired: bool, message: String) -> DomainError {
    DomainError::Upstream {
        status,
        retryable,
        quota_exceeded: false,
        auth_expired,
        message,
    }
}

fn non_empty_str(value: Option<&Value>) -> Option<String> {
    value
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}
