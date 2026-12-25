//! SSRF-protected HTTP/HTTPS image URL fetcher with redirect re-validation.

use crate::domain::{
    validate_and_parse_url, validate_image_bytes, DomainError, ImageFormat, MAX_REDIRECTS,
};
use crate::net_http::send_http_request;
use crate::ports::ImageFetcherPort;

#[derive(Debug, Default)]
pub struct SsrfSafeImageFetcher {
    allow_fetch: bool,
}

impl SsrfSafeImageFetcher {
    #[must_use]
    pub const fn new(allow_fetch: bool) -> Self {
        Self { allow_fetch }
    }
}

impl ImageFetcherPort for SsrfSafeImageFetcher {
    fn fetch_image(
        &self,
        url: &str,
        max_bytes: usize,
        timeout_ms: u64,
    ) -> Result<(Vec<u8>, ImageFormat), DomainError> {
        if !self.allow_fetch {
            return Err(DomainError::UrlFetchDisabled);
        }

        let mut current_url = url.to_string();
        let headers = [("Accept".to_string(), "image/*,*/*;q=0.5".to_string())];

        for _attempt in 0..=MAX_REDIRECTS {
            let parsed = validate_and_parse_url(&current_url, true)?;
            let resp =
                send_http_request(&parsed, "GET", &headers, None, timeout_ms, max_bytes, true)?;

            if matches!(resp.status, 301 | 302 | 303 | 307 | 308) {
                let loc = resp.headers.get("location").ok_or_else(|| {
                    DomainError::FetchFailed("redirect missing Location header".into())
                })?;
                current_url = resolve_redirect(&current_url, loc)?;
                continue;
            }

            if !(200..300).contains(&resp.status) {
                return Err(DomainError::FetchFailed(format!(
                    "image URL returned HTTP {}",
                    resp.status
                )));
            }

            let format = validate_image_bytes(&resp.body, max_bytes)?;
            return Ok((resp.body, format));
        }

        Err(DomainError::FetchFailed("too many redirects".into()))
    }
}

fn resolve_redirect(base_url: &str, location: &str) -> Result<String, DomainError> {
    let loc = location.trim();
    if loc.starts_with("https://") || loc.starts_with("http://") {
        return Ok(loc.to_string());
    }
    let parsed = validate_and_parse_url(base_url, true)?;
    let scheme = if parsed.https { "https" } else { "http" };
    if loc.starts_with('/') {
        Ok(format!("{scheme}://{}{loc}", parsed.host_header()))
    } else {
        Ok(format!("{scheme}://{}/{loc}", parsed.host_header()))
    }
}
