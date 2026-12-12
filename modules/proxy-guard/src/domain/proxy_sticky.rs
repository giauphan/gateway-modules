//! Sticky Session & Dynamic Country Adaptation for `UpstreamProxy`.
//!
//! Clean Architecture: Core Domain Submodule (`domain`).

use super::proxy::{ProxyAuth, UpstreamProxy};
use super::proxy_parser::{
    extract_country_from_username, has_malformed_auth_username, is_rayobyte_password_routed_host,
    replace_country_in_username, replace_existing_country_marker, strip_dynamic_username_suffix,
    url_encode_userinfo,
};
use sha2::{Digest, Sha256};

impl UpstreamProxy {
    /// Returns a copy of this proxy pinned to a sticky session token.
    ///
    /// Rewrites inline `-session-<id>` / `_session_<id>` segments (e.g. Bifrost),
    /// renders configured `sticky_session.username_template`s, or appends
    /// `-sessid-<token>-sesstime-<mins>` for residential gateways.
    pub fn with_sticky_session(&self, session_id: &str) -> Self {
        self.with_sticky_session_for(session_id, None)
    }

    /// Variant of `with_sticky_session` that also accepts an optional country override for template rendering.
    pub fn with_sticky_session_for(
        &self,
        session_id: &str,
        country_override: Option<&str>,
    ) -> Self {
        let trimmed = session_id.trim();
        if trimmed.is_empty() {
            return self.clone();
        }
        let a = match self.auth.as_ref() {
            Some(auth) => auth,
            None => return self.clone(),
        };

        // Compute deterministic 12-char alphanumeric token safe for all proxy vendors
        let digest = Sha256::digest(trimmed.as_bytes());
        let mut token = String::with_capacity(12);
        const HEX: &[u8; 16] = b"0123456789abcdef";
        for &b in &digest[..6] {
            token.push(HEX[(b >> 4) as usize] as char);
            token.push(HEX[(b & 0x0f) as usize] as char);
        }

        if let Some(ref cfg) = self.sticky_session {
            if !cfg.enabled {
                return self.clone();
            }
        }
        self.apply_session_token_for(a, &token, country_override)
    }

    /// Pins an already-minted session token (e.g. extracted from `id-<host>:<port>:<username>`
    /// returned by `/proxies/next`) verbatim onto this proxy's auth username/password & URL.
    pub fn with_pinned_session_token(&self, token: &str, country_override: Option<&str>) -> Self {
        let trimmed = token.trim();
        let Some(a) = self.auth.as_ref() else {
            return self.clone();
        };
        if trimmed.is_empty() {
            return self.clone();
        }
        self.apply_session_token_for(a, trimmed, country_override)
    }

    fn apply_session_token_for(
        &self,
        a: &ProxyAuth,
        token: &str,
        country_override: Option<&str>,
    ) -> Self {
        let rayobyte_password_mode = is_rayobyte_password_routed_host(&self.host)
            || (extract_country_from_username(&a.password).is_some()
                && extract_country_from_username(&a.username).is_none());

        let (new_username, new_password) = if let Some(ref cfg) = self.sticky_session {
            if !cfg.enabled {
                if let Some(replaced) = replace_inline_session_segment(&a.username, token) {
                    (replaced, a.password.clone())
                } else {
                    return self.clone();
                }
            } else if let Some(ref tmpl) = cfg.username_template {
                let country_lower = country_override
                    .or(self.country.as_deref())
                    .unwrap_or("us")
                    .trim()
                    .to_ascii_lowercase();
                let country_upper = country_lower.to_ascii_uppercase();
                let ttl_secs = cfg.ttl_secs.max(60);
                let ttl_mins = ttl_secs.div_ceil(60);
                let base_user = strip_dynamic_username_suffix(&a.username, tmpl);
                let rendered = tmpl
                    .replace("{base_user}", base_user)
                    .replace("{session_id}", token)
                    .replace("{country}", &country_lower)
                    .replace("{COUNTRY}", &country_upper)
                    .replace("{ttl_mins}", &ttl_mins.to_string())
                    .replace("{ttl_secs}", &ttl_secs.to_string());
                if has_malformed_auth_username(&rendered) {
                    return self.clone();
                }
                (rendered, a.password.clone())
            } else if rayobyte_password_mode {
                let updated_pw = replace_inline_session_segment(&a.password, token)
                    .unwrap_or_else(|| format!("{}-session-{token}", a.password));
                (a.username.clone(), updated_pw)
            } else if let Some(replaced) = replace_inline_session_segment(&a.username, token) {
                let ttl_secs = cfg.ttl_secs.max(60);
                let with_ttl = replace_inline_ttl_segment(&replaced, ttl_secs).unwrap_or(replaced);
                (with_ttl, a.password.clone())
            } else {
                let user_lower = a.username.to_ascii_lowercase();
                let base_username = if let Some(idx) = user_lower.find("-sessid-") {
                    &a.username[..idx]
                } else {
                    a.username.as_str()
                };
                let ttl_mins = cfg.ttl_secs.max(60).div_ceil(60);
                (
                    format!("{base_username}-sessid-{token}-sesstime-{ttl_mins}"),
                    a.password.clone(),
                )
            }
        } else {
            if !self.is_residential_product() {
                return self.clone();
            }
            if rayobyte_password_mode {
                let updated_pw = replace_inline_session_segment(&a.password, token)
                    .unwrap_or_else(|| format!("{}-session-{token}", a.password));
                (a.username.clone(), updated_pw)
            } else if let Some(replaced) = replace_inline_session_segment(&a.username, token) {
                let with_ttl = replace_inline_ttl_segment(&replaced, 900).unwrap_or(replaced);
                (with_ttl, a.password.clone())
            } else {
                let user_lower = a.username.to_ascii_lowercase();
                let base_username = if let Some(idx) = user_lower.find("-sessid-") {
                    &a.username[..idx]
                } else {
                    a.username.as_str()
                };
                (
                    format!("{base_username}-sessid-{token}-sesstime-15"),
                    a.password.clone(),
                )
            }
        };

        let mut updated = self.clone();
        let new_auth = ProxyAuth {
            username: new_username.clone(),
            password: new_password,
        };
        updated.url = format!(
            "{}://{}:{}@{}:{}",
            updated.protocol.scheme(),
            url_encode_userinfo(&new_username),
            url_encode_userinfo(&new_auth.password),
            updated.host,
            updated.port
        );
        updated.auth = Some(new_auth);
        updated
    }

    /// Dynamically adapts a residential proxy to target another country if supported by its auth scheme.
    /// E.g., for Oxylabs/BrightData/Bifrost residential pools (`-cc-vn` -> `-cc-us`, `-country-us` -> `-country-jp`),
    /// or when a `sticky_session.username_template` contains `{country}` / `{COUNTRY}`.
    pub fn adapt_country(&self, target_country: &str) -> Option<Self> {
        let a = self.auth.as_ref()?;
        if has_malformed_auth_username(&a.username) {
            return None;
        }
        let target_upper = target_country.trim().to_ascii_uppercase();
        if target_upper.len() != 2 || !target_upper.chars().all(|c| c.is_ascii_alphabetic()) {
            return None;
        }
        let has_country_template = self
            .sticky_session
            .as_ref()
            .filter(|cfg| cfg.enabled)
            .and_then(|cfg| cfg.username_template.as_ref())
            .is_some_and(|tmpl| tmpl.contains("{country}") || tmpl.contains("{COUNTRY}"));

        let has_inline_username_country = extract_country_from_username(&a.username).is_some();
        let has_inline_password_country = extract_country_from_username(&a.password).is_some();
        let rayobyte_password_mode = !has_inline_username_country
            && (has_inline_password_country || is_rayobyte_password_routed_host(&self.host));

        let (replaced_username, replaced_password) = if rayobyte_password_mode {
            let pw = replace_existing_country_marker(&a.password, target_country)
                .or_else(|| Some(format!("{}-country-{target_upper}", a.password)));
            (None, pw)
        } else if !has_country_template || has_inline_username_country {
            (
                replace_country_in_username(&a.username, target_country),
                None,
            )
        } else {
            (None, None)
        };
        if !has_country_template && replaced_username.is_none() && replaced_password.is_none() {
            return None;
        }

        let mut adapted = self.clone();
        adapted.country = Some(target_upper);
        if replaced_username.is_some() || replaced_password.is_some() {
            let new_username = replaced_username.unwrap_or_else(|| a.username.clone());
            let new_password = replaced_password.unwrap_or_else(|| a.password.clone());
            let new_auth = ProxyAuth {
                username: new_username.clone(),
                password: new_password,
            };
            let new_id = super::proxy_parser::compute_proxy_id(
                &adapted.host,
                adapted.port,
                Some(&new_auth),
                adapted.country.as_deref(),
            );
            adapted.id = new_id.clone();
            adapted.name = new_id;
            adapted.url = format!(
                "{}://{}:{}@{}:{}",
                adapted.protocol.scheme(),
                url_encode_userinfo(&new_username),
                url_encode_userinfo(&new_auth.password),
                adapted.host,
                adapted.port
            );
            adapted.auth = Some(new_auth);
        }
        Some(adapted)
    }
}

/// Extracts an explicit inline sticky-session token from a proxy username or concrete proxy ID
/// (`host:port:username`), ignoring unrendered template placeholders like `{session}`.
pub fn extract_inline_session_token_from_id(id_or_user: &str) -> Option<&str> {
    let username = id_or_user
        .rsplit_once(':')
        .map_or(id_or_user, |(_, u)| u)
        .trim();
    let lower = username.to_ascii_lowercase();
    for marker in ["-session-", "_session_", "-sessid-", "_sid."] {
        if let Some(pos) = lower.find(marker) {
            let after = &username[pos + marker.len()..];
            let end = after.find(['-', '_']).unwrap_or(after.len());
            let tok = after[..end].trim();
            if !tok.is_empty() && !tok.contains(['{', '}']) {
                return Some(tok);
            }
        }
    }
    None
}

/// Replaces an inline `-session-<id>`, `_session_<id>`, `-sessid-<id>`, or `_sid.<id>` segment
/// in place while preserving trailing parameters such as `-ttl-300` (e.g. Bifrost residential).
fn replace_inline_session_segment(username: &str, token: &str) -> Option<String> {
    let lower = username.to_ascii_lowercase();
    for marker in ["-session-", "_session_", "-sessid-", "_sid."] {
        if let Some(pos) = lower.find(marker) {
            let prefix = &username[..pos + marker.len()];
            let after = &username[pos + marker.len()..];
            let end = after.find(['-', '_']).unwrap_or(after.len());
            let suffix = &after[end..];
            let mut out = String::with_capacity(prefix.len() + token.len() + suffix.len());
            out.push_str(prefix);
            out.push_str(token);
            out.push_str(suffix);
            return Some(out);
        }
    }
    None
}

/// Replaces an inline `-ttl-<digits>` or `_ttl_<digits>` segment when sticky session config
/// explicitly specifies `ttl_secs`, keeping exit IPs pinned for full Camoufox GeoIP sessions (600-900s).
fn replace_inline_ttl_segment(username: &str, ttl_secs: u64) -> Option<String> {
    let lower = username.to_ascii_lowercase();
    for marker in ["-ttl-", "_ttl_"] {
        if let Some(pos) = lower.find(marker) {
            let prefix = &username[..pos + marker.len()];
            let after = &username[pos + marker.len()..];
            let end = after
                .find(|c: char| !c.is_ascii_digit())
                .unwrap_or(after.len());
            if end == 0 {
                continue;
            }
            let suffix = &after[end..];
            let ttl_str = ttl_secs.to_string();
            let mut out = String::with_capacity(prefix.len() + ttl_str.len() + suffix.len());
            out.push_str(prefix);
            out.push_str(&ttl_str);
            out.push_str(suffix);
            return Some(out);
        }
    }
    None
}
