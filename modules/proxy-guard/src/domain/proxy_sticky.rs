//! Sticky Session & Dynamic Country Adaptation for `UpstreamProxy`.
//!
//! Clean Architecture: Core Domain Submodule (`domain`).

use super::proxy::{ProxyAuth, UpstreamProxy};
use super::proxy_parser::{
    extract_country_from_username, replace_country_in_username, url_encode_userinfo,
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

        let new_username = if let Some(ref cfg) = self.sticky_session {
            if !cfg.enabled {
                return self.clone();
            }
            if let Some(ref tmpl) = cfg.username_template {
                let country_lower = country_override
                    .or(self.country.as_deref())
                    .unwrap_or("us")
                    .trim()
                    .to_ascii_lowercase();
                let country_upper = country_lower.to_ascii_uppercase();
                let ttl_secs = cfg.ttl_secs.max(60);
                let ttl_mins = ttl_secs.div_ceil(60);
                tmpl.replace("{base_user}", &a.username)
                    .replace("{session_id}", &token)
                    .replace("{country}", &country_lower)
                    .replace("{COUNTRY}", &country_upper)
                    .replace("{ttl_mins}", &ttl_mins.to_string())
                    .replace("{ttl_secs}", &ttl_secs.to_string())
            } else if let Some(replaced) = replace_inline_session_segment(&a.username, &token) {
                replaced
            } else {
                let user_lower = a.username.to_ascii_lowercase();
                let base_username = if let Some(idx) = user_lower.find("-sessid-") {
                    &a.username[..idx]
                } else {
                    a.username.as_str()
                };
                let ttl_mins = cfg.ttl_secs.max(60).div_ceil(60);
                format!("{base_username}-sessid-{token}-sesstime-{ttl_mins}")
            }
        } else {
            let host_lower = self.host.to_ascii_lowercase();
            let user_lower = a.username.to_ascii_lowercase();
            let is_residential = host_lower.starts_with("pr.")
                || user_lower.starts_with("customer-")
                || user_lower.contains("resi")
                || user_lower.contains("-sessid-")
                || user_lower.contains("-session-");
            if !is_residential {
                return self.clone();
            }
            if let Some(replaced) = replace_inline_session_segment(&a.username, &token) {
                replaced
            } else {
                let base_username = if let Some(idx) = user_lower.find("-sessid-") {
                    &a.username[..idx]
                } else {
                    a.username.as_str()
                };
                format!("{base_username}-sessid-{token}-sesstime-10")
            }
        };

        let mut updated = self.clone();
        let new_auth = ProxyAuth {
            username: new_username.clone(),
            password: a.password.clone(),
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

        let has_inline_country = extract_country_from_username(&a.username).is_some();
        let replaced_username = if !has_country_template || has_inline_country {
            replace_country_in_username(&a.username, target_country)
        } else {
            None
        };
        if !has_country_template && replaced_username.is_none() {
            return None;
        }

        let mut adapted = self.clone();
        adapted.country = Some(target_upper);
        if let Some(new_username) = replaced_username {
            let new_id = format!("{}:{}:{}", adapted.host, adapted.port, new_username);
            adapted.id = new_id.clone();
            adapted.name = new_id;
            let new_auth = ProxyAuth {
                username: new_username.clone(),
                password: a.password.clone(),
            };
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

/// Replaces an inline `-session-<id>` or `_session_<id>` segment in place while preserving
/// any trailing parameters such as `-ttl-300` (e.g. Bifrost residential proxies).
fn replace_inline_session_segment(username: &str, token: &str) -> Option<String> {
    let lower = username.to_ascii_lowercase();
    for marker in ["-session-", "_session_"] {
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
