//! HTTP Transport Abstraction (`ureq` implementation) and URL/Error Redaction Helpers.

use crate::domain::{validate_optional_proxy_url, DomainError};
use crate::wire::{percent_decode, read_webchannel_stream};
use std::collections::HashMap;
use std::io::BufReader;
use std::sync::Mutex;
use std::time::Duration;

/// Outbound HTTP response captured by `HttpTransport`.
#[derive(Debug, Clone)]
pub struct RawHttpResponse {
    pub headers: HashMap<String, String>,
    pub body: String,
}

/// Pluggable HTTP transport enabling deterministic offline unit tests of `LiveGeminiClient`.
pub trait HttpTransport: Send + Sync {
    fn post(
        &self,
        url: &str,
        headers: &[(String, String)],
        body: &[u8],
        timeout_secs: u64,
    ) -> Result<RawHttpResponse, DomainError>;

    fn get(
        &self,
        url: &str,
        headers: &[(String, String)],
        timeout_secs: u64,
    ) -> Result<RawHttpResponse, DomainError>;

    fn post_with_proxy(
        &self,
        url: &str,
        headers: &[(String, String)],
        body: &[u8],
        timeout_secs: u64,
        _proxy_url: &str,
    ) -> Result<RawHttpResponse, DomainError> {
        self.post(url, headers, body, timeout_secs)
    }

    fn get_with_proxy(
        &self,
        url: &str,
        headers: &[(String, String)],
        timeout_secs: u64,
        _proxy_url: &str,
    ) -> Result<RawHttpResponse, DomainError> {
        self.get(url, headers, timeout_secs)
    }
}

const MAX_POOLED_PROXY_AGENTS: usize = 8;

pub(super) struct UreqTransport {
    direct_agent: ureq::Agent,
    proxy_agents: Mutex<HashMap<String, ureq::Agent>>,
}

impl UreqTransport {
    pub(super) fn new() -> Self {
        let direct_agent = ureq::Agent::config_builder()
            .proxy(None)
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(30)))
            .build()
            .into();
        Self {
            direct_agent,
            proxy_agents: Mutex::new(HashMap::new()),
        }
    }

    fn agent_for_proxy(&self, raw_proxy_url: &str) -> Result<ureq::Agent, DomainError> {
        let normalized = validate_optional_proxy_url(raw_proxy_url)?;
        if normalized.is_empty() {
            return Ok(self.direct_agent.clone());
        }
        if let Ok(guard) = self.proxy_agents.lock() {
            if let Some(existing) = guard.get(&normalized) {
                return Ok(existing.clone());
            }
        }
        let proxy = ureq::Proxy::new(&normalized).map_err(|e| {
            let safe = redact_upstream_error(&e.to_string());
            DomainError::Validation(format!("Invalid proxy_url configuration: {safe}"))
        })?;
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .proxy(Some(proxy))
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(30)))
            .build()
            .into();
        if let Ok(mut guard) = self.proxy_agents.lock() {
            if guard.len() >= MAX_POOLED_PROXY_AGENTS {
                guard.clear();
            }
            guard.insert(normalized, agent.clone());
        }
        Ok(agent)
    }
}

impl HttpTransport for UreqTransport {
    fn post(
        &self,
        url: &str,
        headers: &[(String, String)],
        body: &[u8],
        timeout_secs: u64,
    ) -> Result<RawHttpResponse, DomainError> {
        self.post_with_proxy(url, headers, body, timeout_secs, "")
    }

    fn get(
        &self,
        url: &str,
        headers: &[(String, String)],
        timeout_secs: u64,
    ) -> Result<RawHttpResponse, DomainError> {
        self.get_with_proxy(url, headers, timeout_secs, "")
    }

    fn post_with_proxy(
        &self,
        url: &str,
        headers: &[(String, String)],
        body: &[u8],
        timeout_secs: u64,
        proxy_url: &str,
    ) -> Result<RawHttpResponse, DomainError> {
        let agent = self.agent_for_proxy(proxy_url)?;
        let secs = timeout_secs.clamp(5, 120);
        let mut req = agent
            .post(url)
            .config()
            .timeout_global(Some(Duration::from_secs(secs)))
            .build();
        for (k, v) in headers {
            req = req.header(k, v);
        }
        let mut resp = req.send(body).map_err(|e| {
            let safe = redact_upstream_error(&e.to_string());
            DomainError::Upstream(format!("HTTP POST failed: {safe}"))
        })?;
        read_ureq_response(&mut resp)
    }

    fn get_with_proxy(
        &self,
        url: &str,
        headers: &[(String, String)],
        timeout_secs: u64,
        proxy_url: &str,
    ) -> Result<RawHttpResponse, DomainError> {
        let agent = self.agent_for_proxy(proxy_url)?;
        let secs = timeout_secs.clamp(5, 120);
        let mut req = agent
            .get(url)
            .config()
            .timeout_global(Some(Duration::from_secs(secs)))
            .build();
        for (k, v) in headers {
            req = req.header(k, v);
        }
        let mut resp = req.call().map_err(|e| {
            let safe = redact_upstream_error(&e.to_string());
            DomainError::Upstream(format!("HTTP GET failed: {safe}"))
        })?;
        if url.contains("TYPE=xmlhttp") {
            read_ureq_webchannel_response(&mut resp)
        } else {
            read_ureq_response(&mut resp)
        }
    }
}

const MAX_WEBCHANNEL_STREAM_BYTES: usize = 16 * 1024 * 1024;

fn collect_ureq_headers(resp: &ureq::http::Response<ureq::Body>) -> HashMap<String, String> {
    let mut headers = HashMap::new();
    for (name, val) in resp.headers() {
        if let Ok(v) = val.to_str() {
            headers.insert(name.as_str().to_ascii_lowercase(), v.to_string());
        }
    }
    headers
}

fn read_ureq_response(
    resp: &mut ureq::http::Response<ureq::Body>,
) -> Result<RawHttpResponse, DomainError> {
    let headers = collect_ureq_headers(resp);
    let body = resp.body_mut().read_to_string().map_err(|e| {
        let safe = redact_upstream_error(&e.to_string());
        DomainError::Upstream(format!("Failed reading HTTP response body: {safe}"))
    })?;
    Ok(RawHttpResponse { headers, body })
}

fn read_ureq_webchannel_response(
    resp: &mut ureq::http::Response<ureq::Body>,
) -> Result<RawHttpResponse, DomainError> {
    let headers = collect_ureq_headers(resp);
    let mut reader = BufReader::new(resp.body_mut().as_reader());
    let body = read_webchannel_stream(&mut reader, MAX_WEBCHANNEL_STREAM_BYTES).map_err(|e| {
        let safe = redact_upstream_error(&e);
        DomainError::Upstream(format!("Failed reading WebChannel stream: {safe}"))
    })?;
    Ok(RawHttpResponse { headers, body })
}

/// Joins additional query parameters onto a URL safely using `?` or `&`.
pub fn append_query_params(base_url: &str, query_params: &str) -> String {
    let base = base_url.split('#').next().unwrap_or(base_url);
    let clean_params = query_params.trim_start_matches(['?', '&']);
    if clean_params.is_empty() {
        return base.to_string();
    }
    if base.ends_with('?') || base.ends_with('&') {
        format!("{base}{clean_params}")
    } else if base.contains('?') {
        format!("{base}&{clean_params}")
    } else {
        format!("{base}?{clean_params}")
    }
}

/// Strips sensitive session query tokens (`gsessionid`, `SID`, `key`, `api_key`, `at`, `$httpHeaders`)
/// and URL userinfo credentials (`http://user:password@host`) from upstream error strings.
pub fn redact_upstream_error(raw: &str) -> String {
    let without_userinfo = redact_url_userinfo(raw);
    let mut out = String::with_capacity(without_userinfo.len());
    let bytes = without_userinfo.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'?' || b == b'&' {
            out.push(b as char);
            i += 1;
            let key_start = i;
            while i < bytes.len()
                && !matches!(
                    bytes[i],
                    b'=' | b'&' | b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\'' | b')' | b']'
                )
            {
                i += 1;
            }
            let key_raw = &without_userinfo[key_start..i];
            out.push_str(key_raw);
            if i < bytes.len() && bytes[i] == b'=' {
                out.push('=');
                i += 1;
                let val_start = i;
                while i < bytes.len()
                    && !matches!(
                        bytes[i],
                        b'&' | b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\'' | b')' | b']' | b'#'
                    )
                {
                    i += 1;
                }
                let decoded_key = percent_decode(key_raw);
                if is_sensitive_query_key(&decoded_key) {
                    out.push_str("[REDACTED]");
                } else {
                    out.push_str(&without_userinfo[val_start..i]);
                }
            }
        } else {
            let ch = without_userinfo[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8().max(1);
        }
    }
    out
}

fn redact_url_userinfo(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find("://") {
        let after_scheme = pos + 3;
        out.push_str(&rest[..after_scheme]);
        rest = &rest[after_scheme..];
        let end = rest
            .find(['/', '?', '#', ' ', '\t', '\r', '\n', '"', '\''])
            .unwrap_or(rest.len());
        let authority = &rest[..end];
        if let Some((userinfo, host_part)) = authority.rsplit_once('@') {
            if let Some((user, _pass)) = userinfo.split_once(':') {
                out.push_str(user);
                out.push_str(":[REDACTED]@");
            } else {
                out.push_str("[REDACTED]@");
            }
            out.push_str(host_part);
        } else {
            out.push_str(authority);
        }
        rest = &rest[end..];
    }
    out.push_str(rest);
    out
}

fn is_sensitive_query_key(key: &str) -> bool {
    matches!(
        key.trim().to_ascii_lowercase().as_str(),
        "gsessionid" | "sid" | "key" | "api_key" | "at" | "$httpheaders" | "token" | "access_token"
    )
}
