//! Google `OAuth2` PKCE, Token Exchange/Refresh, and `google-colab-cli` Profile Importer.

use crate::domain::DomainError;
use crate::ports::{DiscoveredCliProfile, OAuthPort, OAuthTokenResponse};
use ring::digest;
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::Value;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::time::Duration;

const DEFAULT_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const DEFAULT_USERINFO_URL: &str = "https://www.googleapis.com/oauth2/v2/userinfo";

#[must_use]
pub fn base64url_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((bytes.len() * 4).div_ceil(3));
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        out.push(char::from(TABLE[usize::from(b0 >> 2)]));
        out.push(char::from(
            TABLE[usize::from(((b0 & 0x03) << 4) | (b1 >> 4))],
        ));
        if chunk.len() > 1 {
            out.push(char::from(
                TABLE[usize::from(((b1 & 0x0f) << 2) | (b2 >> 6))],
            ));
        }
        if chunk.len() > 2 {
            out.push(char::from(TABLE[usize::from(b2 & 0x3f)]));
        }
    }
    out
}

#[must_use]
pub fn url_encode_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            use std::fmt::Write;
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// Generates `(code_verifier, code_challenge_s256, state)` using CSPRNG (`ring::rand::SystemRandom`).
///
/// # Errors
/// Returns `DomainError::Dispatch` if OS random generation fails.
pub fn generate_pkce_and_state() -> Result<(String, String, String), DomainError> {
    let rng = SystemRandom::new();
    let mut verifier_bytes = [0_u8; 32];
    let mut state_bytes = [0_u8; 24];
    rng.fill(&mut verifier_bytes)
        .map_err(|_| DomainError::Dispatch("CSPRNG failure".to_string()))?;
    rng.fill(&mut state_bytes)
        .map_err(|_| DomainError::Dispatch("CSPRNG failure".to_string()))?;

    let verifier = base64url_encode(&verifier_bytes);
    let challenge_digest = digest::digest(&digest::SHA256, verifier.as_bytes());
    let challenge = base64url_encode(challenge_digest.as_ref());
    let state = base64url_encode(&state_bytes);
    Ok((verifier, challenge, state))
}

pub struct LiveOAuthAdapter {
    token_url: String,
    userinfo_url: String,
    cli_config_dir: Option<PathBuf>,
    proxy_url: Option<String>,
}

impl LiveOAuthAdapter {
    #[must_use]
    pub fn new(
        token_url: Option<String>,
        userinfo_url: Option<String>,
        cli_config_dir: Option<PathBuf>,
        proxy_url: Option<String>,
    ) -> Self {
        Self {
            token_url: token_url
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| DEFAULT_TOKEN_URL.to_string()),
            userinfo_url: userinfo_url
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| DEFAULT_USERINFO_URL.to_string()),
            cli_config_dir,
            proxy_url: proxy_url.filter(|s| !s.trim().is_empty()),
        }
    }

    fn build_agent(&self) -> Result<ureq::Agent, DomainError> {
        let mut builder = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(15)))
            .timeout_connect(Some(Duration::from_secs(5)));
        if let Some(ref p_url) = self.proxy_url {
            let proxy = ureq::Proxy::new(p_url)
                .map_err(|e| DomainError::Dispatch(format!("invalid proxy_url '{p_url}': {e}")))?;
            builder = builder.proxy(Some(proxy));
        }
        Ok(builder.build().into())
    }

    fn fetch_email(&self, access_token: &str) -> Option<String> {
        let agent = self.build_agent().ok()?;
        let mut resp = agent
            .get(&self.userinfo_url)
            .header("authorization", &format!("Bearer {access_token}"))
            .call()
            .ok()?;
        let val: Value = resp.body_mut().read_json().ok()?;
        val.get("email")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    }

    fn resolve_cli_dir(&self) -> Option<PathBuf> {
        if let Some(ref custom) = self.cli_config_dir {
            return Some(custom.clone());
        }
        if let Ok(env_dir) = std::env::var("COLAB_CLI_CONFIG_DIR") {
            let p = PathBuf::from(env_dir.trim());
            if !p.as_os_str().is_empty() {
                return Some(p);
            }
        }
        std::env::var("HOME")
            .ok()
            .map(|h| PathBuf::from(h).join(".config").join("colab-cli"))
    }
}

impl OAuthPort for LiveOAuthAdapter {
    fn exchange_code(
        &self,
        client_id: &str,
        client_secret: Option<&str>,
        code: &str,
        code_verifier: &str,
        redirect_uri: &str,
    ) -> Result<OAuthTokenResponse, DomainError> {
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("client_id", client_id),
            ("code", code),
            ("code_verifier", code_verifier),
            ("redirect_uri", redirect_uri),
        ];
        if let Some(secret) = client_secret.filter(|s| !s.trim().is_empty()) {
            form.push(("client_secret", secret));
        }

        let agent = self.build_agent()?;
        let mut resp = agent
            .post(&self.token_url)
            .send_form(form)
            .map_err(|e| DomainError::Unauthorized(format!("OAuth code exchange failed: {e}")))?;
        let val: Value = resp
            .body_mut()
            .read_json()
            .map_err(|e| DomainError::Dispatch(format!("invalid OAuth token JSON: {e}")))?;

        let access_token = val
            .get("access_token")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                DomainError::Unauthorized("missing access_token in OAuth response".to_string())
            })?
            .to_string();
        let refresh_token = val
            .get("refresh_token")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let email = self.fetch_email(&access_token);

        Ok(OAuthTokenResponse {
            access_token,
            refresh_token,
            email,
        })
    }

    fn refresh_access_token(
        &self,
        client_id: &str,
        client_secret: Option<&str>,
        refresh_token: &str,
    ) -> Result<OAuthTokenResponse, DomainError> {
        let mut form = vec![
            ("grant_type", "refresh_token"),
            ("client_id", client_id),
            ("refresh_token", refresh_token),
        ];
        if let Some(secret) = client_secret.filter(|s| !s.trim().is_empty()) {
            form.push(("client_secret", secret));
        }

        let agent = self.build_agent()?;
        let mut resp = agent
            .post(&self.token_url)
            .send_form(form)
            .map_err(|e| DomainError::Unauthorized(format!("OAuth refresh failed: {e}")))?;
        let val: Value = resp
            .body_mut()
            .read_json()
            .map_err(|e| DomainError::Dispatch(format!("invalid OAuth refresh JSON: {e}")))?;

        let access_token = val
            .get("access_token")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                DomainError::Unauthorized("missing access_token in refresh response".to_string())
            })?
            .to_string();
        let new_refresh = val
            .get("refresh_token")
            .and_then(Value::as_str)
            .map(str::to_string);

        Ok(OAuthTokenResponse {
            access_token,
            refresh_token: new_refresh,
            email: None,
        })
    }

    fn scan_cli_profiles(&self) -> Result<Vec<DiscoveredCliProfile>, DomainError> {
        let Some(root) = self.resolve_cli_dir() else {
            return Ok(Vec::new());
        };
        if !root.is_dir() {
            return Ok(Vec::new());
        }

        let mut discovered = Vec::new();
        if let Some(default_prof) = read_profile_dir(&root, "default") {
            discovered.push(default_prof);
        }

        let profiles_dir = root.join("profiles");
        if profiles_dir.is_dir() {
            let entries = std::fs::read_dir(&profiles_dir).map_err(|e| {
                DomainError::Storage(format!("read colab-cli profiles failed: {e}"))
            })?;
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    if let Some(name) = path.file_name().and_then(OsStr::to_str) {
                        if let Some(prof) = read_profile_dir(&path, name) {
                            discovered.push(prof);
                        }
                    }
                }
            }
        }
        Ok(discovered)
    }
}

fn read_profile_dir(dir: &Path, profile_name: &str) -> Option<DiscoveredCliProfile> {
    for candidate in ["credentials.json", "token.json", "auth.json"] {
        let file = dir.join(candidate);
        if let Ok(raw) = std::fs::read_to_string(&file) {
            if let Ok(val) = serde_json::from_str::<Value>(&raw) {
                let access_token = val
                    .get("access_token")
                    .or_else(|| val.get("token"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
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
                return Some(DiscoveredCliProfile {
                    profile_name: profile_name.to_string(),
                    email,
                    access_token,
                    refresh_token,
                });
            }
        }
    }
    None
}

/// Discovered local `OAuth2` client configuration with redirect compatibility metadata.
#[derive(Debug, Clone)]
pub struct DiscoveredOAuthClient {
    pub client_id: String,
    pub client_secret: Option<String>,
    pub supports_remote_redirect: bool,
}

const BUNDLED_COLAB_OAUTH_CONFIG: &str = include_str!("../../oauth_config.json");

/// Auto-discovers a local `google-colab-cli` `oauth_config.json` on the host, falling back
/// to the bundled public `google-colab-cli` desktop OAuth client so 1-click Google login
/// works out of the box even on hosts/containers without `google-colab-cli` installed.
#[must_use]
pub fn discover_colab_cli_oauth_client() -> Option<DiscoveredOAuthClient> {
    if let Ok(env_path) = std::env::var("COLAB_CLI_OAUTH_CONFIG") {
        let p = PathBuf::from(env_path.trim());
        if let Some(found) = parse_oauth_client_config_file(&p) {
            return Some(found);
        }
    }
    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(exe_dir) = exe_path.parent() {
            if let Some(found) = parse_oauth_client_config_file(&exe_dir.join("oauth_config.json"))
            {
                return Some(found);
            }
        }
    }
    let mut lib_roots = vec![PathBuf::from("/usr/local/lib")];
    if let Ok(home_str) = std::env::var("HOME") {
        let home = PathBuf::from(home_str);
        let direct_candidates = [
            home.join(".colab-cli-oauth-config.json"),
            home.join(".config")
                .join("colab-cli")
                .join("oauth_config.json"),
        ];
        for candidate in &direct_candidates {
            if let Some(found) = parse_oauth_client_config_file(candidate) {
                return Some(found);
            }
        }
        lib_roots.insert(0, home.join(".local/lib"));
        lib_roots.insert(0, home.join(".local/share/uv/tools/google-colab-cli/lib"));
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let bin = dir.join("colab");
            if let Ok(resolved) = std::fs::canonicalize(&bin) {
                if let Some(venv_lib) = resolved
                    .parent()
                    .and_then(Path::parent)
                    .map(|p| p.join("lib"))
                {
                    if !lib_roots.contains(&venv_lib) {
                        lib_roots.push(venv_lib);
                    }
                }
            }
        }
    }
    for lib_root in &lib_roots {
        if let Ok(entries) = std::fs::read_dir(lib_root) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                if name.to_str().is_some_and(|n| n.starts_with("python")) {
                    let cfg_path = entry
                        .path()
                        .join("site-packages")
                        .join("colab_cli")
                        .join("oauth_config.json");
                    if let Some(found) = parse_oauth_client_config_file(&cfg_path) {
                        return Some(found);
                    }
                }
            }
        }
    }
    parse_oauth_client_config_str(BUNDLED_COLAB_OAUTH_CONFIG)
}

fn parse_oauth_client_config_file(path: &Path) -> Option<DiscoveredOAuthClient> {
    let raw = std::fs::read_to_string(path).ok()?;
    parse_oauth_client_config_str(&raw)
}

fn parse_oauth_client_config_str(raw: &str) -> Option<DiscoveredOAuthClient> {
    let val: Value = serde_json::from_str(raw).ok()?;
    let section = val
        .get("installed")
        .or_else(|| val.get("web"))
        .unwrap_or(&val);
    let client_id = section
        .get("client_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_string();
    let client_secret = section
        .get("client_secret")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let has_remote_uri = section
        .get("redirect_uris")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter().any(|u| {
                u.as_str().is_some_and(|s| {
                    s.contains("sdk.cloud.google.com/applicationdefaultauthcode.html")
                })
            })
        });
    let supports_remote_redirect = has_remote_uri || client_id.starts_with("764086051850-");
    Some(DiscoveredOAuthClient {
        client_id,
        client_secret,
        supports_remote_redirect,
    })
}
