//! HTTP Request Optimizer for Outgoing Upstream Requests.
//!
//! Clean Architecture: Infrastructure Adapter Layer.
//! Strips unnecessary headers and query parameters before forwarding to paid upstream proxies,
//! directly reducing bytes-on-wire and therefore proxy bandwidth costs.

pub mod constants;
pub use constants::*;

/// Rewrites an HTTP header block to minimize bytes-on-wire to the upstream proxy.
///
/// Performs three operations:
/// 1. Strips unnecessary tracking/fingerprinting request headers.
/// 2. Strips tracking query parameters from the request URL.
/// 3. Preserves high-ratio client compression encodings (`zstd`, `br`, `gzip`, `deflate`)
///    while adding `Accept-Encoding: gzip, deflate` when the client omitted the header.
///
/// Returns the rewritten header bytes. If parsing fails, returns the original unchanged.
pub fn optimize_request_headers(raw_headers: &[u8]) -> Vec<u8> {
    optimize_request_headers_for_target(raw_headers, true)
}

/// Rewrites an HTTP header block for either an upstream HTTP/HTTPS proxy (`via_http_proxy = true`,
/// keeping absolute-form request targets) or a direct/SOCKS5 origin connection (`via_http_proxy = false`,
/// converting `GET http://host/path HTTP/1.1` into origin-form `GET /path HTTP/1.1` and ensuring `Host:`).
pub fn optimize_request_headers_for_target(raw_headers: &[u8], via_http_proxy: bool) -> Vec<u8> {
    optimize_request_headers_with_keep_alive(raw_headers, via_http_proxy, false)
}

/// Rewrites an HTTP header block with explicit control over upstream connection persistence
/// (`keep_alive = true` emits `Connection: keep-alive` for framed/pooled upstream transports;
/// `keep_alive = false` emits `Connection: close` for EOF-framed single-request hops).
pub fn optimize_request_headers_with_keep_alive(
    raw_headers: &[u8],
    via_http_proxy: bool,
    keep_alive: bool,
) -> Vec<u8> {
    let header_str = match std::str::from_utf8(raw_headers) {
        Ok(s) => s,
        Err(_) => return raw_headers.to_vec(),
    };

    let mut lines = header_str.lines();
    let request_line = match lines.next() {
        Some(l) => l,
        None => return raw_headers.to_vec(),
    };

    // Rewrite the request line to strip tracking query params (and convert to origin-form when direct/SOCKS5)
    let (rewritten_request_line, derived_host) = if via_http_proxy {
        (strip_tracking_params_from_request_line(request_line), None)
    } else {
        to_origin_form_request_line(request_line)
    };

    let mut output = Vec::with_capacity(raw_headers.len());
    output.extend_from_slice(rewritten_request_line.as_bytes());
    output.extend_from_slice(b"\r\n");

    // Pass 1: Collect connection options named by original Connection headers (zero-copy slices)
    let mut connection_options: Vec<&str> = Vec::new();
    let mut header_lines: Vec<&str> = Vec::new();

    for line in lines {
        if line.is_empty() || line == "\r" {
            break;
        }
        let line_trimmed = line.trim_end_matches('\r');
        if let Some(val) = strip_prefix_ignore_ascii_case(line_trimmed, "connection:") {
            for token in val.split(',') {
                let trimmed = token.trim();
                if !trimmed.is_empty() {
                    connection_options.push(trimmed);
                }
            }
        }
        header_lines.push(line_trimmed);
    }

    // Pass 2: Emit filtered and optimized headers
    let mut has_accept_encoding = false;
    let mut has_host = false;

    for line in header_lines {
        let header_name = get_header_name(line);

        if header_name.eq_ignore_ascii_case("host") {
            has_host = true;
        }

        // Strip headers named by client Connection options
        if connection_options
            .iter()
            .any(|opt| opt.eq_ignore_ascii_case(header_name))
        {
            continue;
        }

        // Connection header will be emitted as "Connection: close" at the end
        if header_name.eq_ignore_ascii_case("connection") {
            continue;
        }

        // Detect and handle Accept-Encoding
        if let Some(val) = strip_prefix_ignore_ascii_case(line, "accept-encoding:") {
            has_accept_encoding = true;
            if let Some(optimized) = compute_optimized_accept_encoding(val) {
                output.extend_from_slice(optimized.as_bytes());
            } else {
                // Preserve client's explicit exclusion or unhandled coding
                output.extend_from_slice(line.as_bytes());
                output.extend_from_slice(b"\r\n");
            }
            continue;
        }

        // Skip stripped headers
        if should_strip_header(header_name) {
            continue;
        }

        output.extend_from_slice(line.as_bytes());
        output.extend_from_slice(b"\r\n");
    }

    if !has_host {
        if let Some(host) = derived_host {
            output.extend_from_slice(format!("Host: {host}\r\n").as_bytes());
        }
    }

    // Add missing headers
    if !has_accept_encoding {
        output.extend_from_slice(b"Accept-Encoding: gzip, deflate\r\n");
    }
    if keep_alive {
        output.extend_from_slice(b"Connection: keep-alive\r\n\r\n");
    } else {
        output.extend_from_slice(b"Connection: close\r\n\r\n");
    }

    output
}

fn to_origin_form_request_line(request_line: &str) -> (String, Option<String>) {
    let cleaned = strip_tracking_params_from_request_line(request_line);
    let parts: Vec<&str> = cleaned.splitn(3, ' ').collect();
    if parts.len() < 3 {
        return (cleaned, None);
    }
    let method = parts[0];
    let target = parts[1];
    let version = parts[2];

    let rest = if let Some(r) = target.strip_prefix("http://") {
        r
    } else if let Some(r) = target.strip_prefix("https://") {
        r
    } else {
        return (cleaned, None);
    };

    let rest_no_frag = rest.split('#').next().unwrap_or(rest);
    let (authority, path) = match rest_no_frag.find('/') {
        Some(idx) => (&rest_no_frag[..idx], &rest_no_frag[idx..]),
        None => match rest_no_frag.find('?') {
            Some(q_idx) => (&rest_no_frag[..q_idx], &rest_no_frag[q_idx..]),
            None => (rest_no_frag, "/"),
        },
    };
    let origin_path = if path.starts_with('?') {
        format!("/{path}")
    } else if path.is_empty() {
        "/".to_string()
    } else {
        path.to_string()
    };
    let host = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority)
        .to_string();
    let derived = (!host.is_empty()).then_some(host);
    (format!("{method} {origin_path} {version}"), derived)
}

fn strip_prefix_ignore_ascii_case<'a>(s: &'a str, prefix_lower: &str) -> Option<&'a str> {
    if s.len() < prefix_lower.len() {
        return None;
    }
    let prefix_bytes = prefix_lower.as_bytes();
    let head = s.as_bytes().get(..prefix_bytes.len())?;
    if head.eq_ignore_ascii_case(prefix_bytes) && s.is_char_boundary(prefix_bytes.len()) {
        Some(&s[prefix_bytes.len()..])
    } else {
        None
    }
}

fn get_header_name(line: &str) -> &str {
    line.split(':').next().unwrap_or("").trim()
}

fn should_strip_header(header_name: &str) -> bool {
    STRIPPED_REQUEST_HEADERS
        .iter()
        .any(|&h| h.eq_ignore_ascii_case(header_name))
}

struct AcceptCoding {
    name: String,
    q: f32,
}

fn parse_accept_encoding(val: &str) -> Vec<AcceptCoding> {
    let mut codings = Vec::new();
    for part in val.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let mut subparts = part.split(';');
        let name = subparts.next().unwrap_or("").trim().to_ascii_lowercase();
        let mut q = 1.0f32;
        for param in subparts {
            let param = param.trim();
            if let Some(q_str) = strip_prefix_ignore_ascii_case(param, "q=") {
                if let Ok(parsed_q) = q_str.trim().parse::<f32>() {
                    if parsed_q.is_finite() {
                        q = parsed_q;
                    }
                }
            }
        }
        codings.push(AcceptCoding { name, q });
    }
    codings
}

fn is_coding_explicitly_acceptable(codings: &[AcceptCoding], target: &str) -> bool {
    for c in codings {
        if c.name == target {
            return c.q > 0.0;
        }
    }
    false
}

fn is_coding_acceptable(codings: &[AcceptCoding], target: &str) -> bool {
    let mut wildcard_q = None;
    for c in codings {
        if c.name == target {
            return c.q > 0.0;
        }
        if c.name == "*" {
            wildcard_q = Some(c.q > 0.0);
        }
    }
    wildcard_q.unwrap_or(false)
}

fn compute_optimized_accept_encoding(val: &str) -> Option<String> {
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return None;
    }
    let codings = parse_accept_encoding(trimmed);
    let mut selected: Vec<&'static str> = Vec::with_capacity(4);
    // Preserve high-compression codecs (`zstd`, `br`) whenever explicitly advertised by the client
    // (saves 20-32% wire payload vs forcing fallback to gzip/deflate; proxy pipes raw compressed bytes).
    if is_coding_explicitly_acceptable(&codings, "zstd") {
        selected.push("zstd");
    }
    if is_coding_explicitly_acceptable(&codings, "br") {
        selected.push("br");
    }
    if is_coding_acceptable(&codings, "gzip") {
        selected.push("gzip");
    }
    if is_coding_acceptable(&codings, "deflate") {
        selected.push("deflate");
    }

    if selected.is_empty() {
        None
    } else {
        Some(format!("Accept-Encoding: {}\r\n", selected.join(", ")))
    }
}

/// Strips known tracking query parameters from the HTTP request line.
///
/// Input:  `GET /page?utm_source=google&id=123&fbclid=abc HTTP/1.1`
/// Output: `GET /page?id=123 HTTP/1.1`
pub fn strip_tracking_params_from_request_line(request_line: &str) -> String {
    let parts: Vec<&str> = request_line.splitn(3, ' ').collect();
    if parts.len() < 3 {
        return request_line.to_string();
    }

    let method = parts[0];
    let url = parts[1];
    let version = parts[2];

    let cleaned_url = strip_tracking_params_from_url(url);
    format!("{method} {cleaned_url} {version}")
}

/// Strips known tracking query parameters from a URL path.
///
/// Handles both relative paths (`/page?utm=x`) and absolute URLs (`http://host/page?utm=x`).
pub fn strip_tracking_params_from_url(url: &str) -> String {
    let (without_frag, frag_opt) = match url.find('#') {
        Some(f_idx) => (&url[..f_idx], Some(&url[f_idx..])),
        None => (url, None),
    };
    let (path_part, query_part) = match without_frag.find('?') {
        Some(idx) => (&without_frag[..idx], Some(&without_frag[idx + 1..])),
        None => (without_frag, None),
    };

    let suffix = frag_opt.unwrap_or("");
    let query = match query_part {
        None => return url.to_string(),
        Some("") => return format!("{path_part}{suffix}"),
        Some(q) => q,
    };

    let kept: Vec<&str> = query
        .split('&')
        .filter(|param| {
            let key = param.split('=').next().unwrap_or(*param);
            !STRIPPED_QUERY_PARAMS
                .iter()
                .any(|&s| s.eq_ignore_ascii_case(key))
        })
        .collect();

    if kept.is_empty() {
        format!("{path_part}{suffix}")
    } else {
        format!("{path_part}?{}{suffix}", kept.join("&"))
    }
}

/// Returns the domain cost savings estimate from stripping tracking parameters.
/// Each stripped parameter saves approximately 20–80 bytes on the wire.
pub fn count_stripped_params(url: &str) -> usize {
    let without_frag = url.split('#').next().unwrap_or(url);
    let query = match without_frag.find('?') {
        Some(idx) => &without_frag[idx + 1..],
        None => return 0,
    };

    query
        .split('&')
        .filter(|param| {
            let key = param.split('=').next().unwrap_or(*param);
            STRIPPED_QUERY_PARAMS
                .iter()
                .any(|&s| s.eq_ignore_ascii_case(key))
        })
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_strip_utm_params() {
        let url = "/page?id=123&utm_source=google&utm_medium=cpc&utm_campaign=promo";
        let cleaned = strip_tracking_params_from_url(url);
        assert_eq!(cleaned, "/page?id=123");
        assert!(!cleaned.contains("utm_source"));
        assert!(!cleaned.contains("utm_medium"));
        assert!(!cleaned.contains("utm_campaign"));
    }

    #[test]
    fn test_strip_fbclid() {
        let url = "/checkout?product=42&fbclid=IwAR123abc&gclid=xyz";
        let cleaned = strip_tracking_params_from_url(url);
        assert_eq!(cleaned, "/checkout?product=42");
    }

    #[test]
    fn test_strip_omnisend_parameter() {
        let url = "/product/view?id=99&omnisendContactID=abc123xyz";
        let cleaned = strip_tracking_params_from_url(url);
        assert_eq!(cleaned, "/product/view?id=99");
        assert_eq!(count_stripped_params(url), 1);
    }

    #[test]
    fn test_no_query_passthrough() {
        let url = "/api/products";
        let cleaned = strip_tracking_params_from_url(url);
        assert_eq!(cleaned, "/api/products");
    }

    #[test]
    fn test_all_params_stripped_removes_question_mark() {
        let url = "/track?utm_source=g&fbclid=x";
        let cleaned = strip_tracking_params_from_url(url);
        assert_eq!(cleaned, "/track");
    }

    #[test]
    fn test_optimize_request_headers_strips_sec_ch_ua() {
        let raw = b"GET /page HTTP/1.1\r\nHost: example.com\r\nsec-ch-ua: \"Chromium\";v=\"120\"\r\nReferer: https://google.com\r\n\r\n";
        let optimized = optimize_request_headers(raw);
        let s = std::str::from_utf8(&optimized).unwrap();
        assert!(!s.contains("sec-ch-ua"), "sec-ch-ua should be stripped");
        assert!(!s.contains("Referer"), "Referer should be stripped");
        assert!(s.contains("Accept-Encoding: gzip"), "gzip should be added");
    }

    #[test]
    fn test_optimize_preserves_zstd_and_br_accept_encoding() {
        let raw = b"GET / HTTP/1.1\r\nHost: example.com\r\nAccept-Encoding: br, zstd, gzip, deflate\r\n\r\n";
        let optimized = optimize_request_headers(raw);
        let s = std::str::from_utf8(&optimized).unwrap();
        assert!(
            s.contains("Accept-Encoding: zstd, br, gzip, deflate\r\n"),
            "must preserve zstd and br codecs, got: {s}"
        );
        // Should not have duplicate accept-encoding
        assert_eq!(s.matches("Accept-Encoding").count(), 1);
    }

    #[test]
    fn test_optimize_accept_encoding_excludes_unadvertised_deflate() {
        let raw = b"GET / HTTP/1.1\r\nHost: example.com\r\nAccept-Encoding: br, gzip\r\n\r\n";
        let optimized = optimize_request_headers(raw);
        let s = std::str::from_utf8(&optimized).unwrap();
        assert!(s.contains("Accept-Encoding: br, gzip\r\n"));
        assert!(!s.contains("deflate"));
        assert!(!s.contains("zstd"));
    }

    #[test]
    fn test_optimize_accept_encoding_respects_q0() {
        let raw =
            b"GET / HTTP/1.1\r\nHost: example.com\r\nAccept-Encoding: zstd;q=0, br;q=0, gzip, deflate;q=0\r\n\r\n";
        let optimized = optimize_request_headers(raw);
        let s = std::str::from_utf8(&optimized).unwrap();
        assert!(s.contains("Accept-Encoding: gzip\r\n"));
        assert!(!s.contains("deflate\r\n"));
        assert!(!s.contains("zstd"));
        assert!(!s.contains("br"));
    }

    #[test]
    fn test_optimize_accept_encoding_preserves_br_only() {
        let raw = b"GET / HTTP/1.1\r\nHost: example.com\r\nAccept-Encoding: br\r\n\r\n";
        let optimized = optimize_request_headers(raw);
        let s = std::str::from_utf8(&optimized).unwrap();
        assert!(s.contains("Accept-Encoding: br\r\n"));
        assert!(!s.contains("gzip"));
    }

    #[test]
    fn test_optimize_accept_encoding_preserves_zstd_only() {
        let raw = b"GET / HTTP/1.1\r\nHost: example.com\r\nAccept-Encoding: zstd\r\n\r\n";
        let optimized = optimize_request_headers(raw);
        let s = std::str::from_utf8(&optimized).unwrap();
        assert!(s.contains("Accept-Encoding: zstd\r\n"));
        assert!(!s.contains("gzip"));
    }

    #[test]
    fn test_optimize_strips_headers_named_in_connection_header() {
        let raw = b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Hop-Token: secret\r\nConnection: X-Hop-Token\r\n\r\n";
        let optimized = optimize_request_headers(raw);
        let s = std::str::from_utf8(&optimized).unwrap();
        assert!(!s.contains("X-Hop-Token"));
        assert!(s.contains("Connection: close"));
    }

    #[test]
    fn test_optimize_preserves_identity_accept_encoding() {
        let raw = b"GET / HTTP/1.1\r\nHost: example.com\r\nAccept-Encoding: identity\r\n\r\n";
        let optimized = optimize_request_headers(raw);
        let s = std::str::from_utf8(&optimized).unwrap();
        assert!(s.contains("Accept-Encoding: identity"));
        assert!(!s.contains("gzip"));
    }

    #[test]
    fn test_optimize_preserves_explicit_gzip_exclusion() {
        let raw =
            b"GET / HTTP/1.1\r\nHost: example.com\r\nAccept-Encoding: gzip;q=0, identity\r\n\r\n";
        let optimized = optimize_request_headers(raw);
        let s = std::str::from_utf8(&optimized).unwrap();
        assert!(s.contains("Accept-Encoding: gzip;q=0, identity"));
    }

    #[test]
    fn test_optimize_strips_proxy_authorization() {
        let raw = b"GET / HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: Basic dXNlcjpwYXNz\r\n\r\n";
        let optimized = optimize_request_headers(raw);
        let s = std::str::from_utf8(&optimized).unwrap();
        assert!(!s.to_ascii_lowercase().contains("proxy-authorization"));
    }

    #[test]
    fn test_generic_source_and_ref_params_preserved() {
        let url = "/api/v1/inventory?source=warehouse_north&ref=pos_terminal_1";
        let cleaned = strip_tracking_params_from_url(url);
        assert_eq!(
            cleaned,
            "/api/v1/inventory?source=warehouse_north&ref=pos_terminal_1"
        );
    }

    #[test]
    fn test_count_stripped_params() {
        let url = "/p?id=1&utm_source=x&utm_campaign=y&fbclid=z&gclid=w";
        assert_eq!(count_stripped_params(url), 4);
    }

    #[test]
    fn test_optimize_strips_all_internal_routing_headers() {
        let raw = concat!(
            "GET /api/data HTTP/1.1\r\n",
            "Host: example.com\r\n",
            "X-Proxy-Provider: meta\r\n",
            "X-Target-Provider: muse\r\n",
            "X-Service-Provider: domain\r\n",
            "X-Proxy-Tier: clean_strict\r\n",
            "X-Clean-Tier: clean_prefer\r\n",
            "X-Proxy-Dynamic-Clean: true\r\n",
            "X-Proxy-Clean: 1\r\n",
            "X-Proxy-Round-Robin: true\r\n",
            "X-Proxy-RR: 1\r\n",
            "X-Proxy-Round_Robin: yes\r\n",
            "X-Custom-App-Header: keep-me\r\n\r\n"
        );
        let optimized = optimize_request_headers(raw.as_bytes());
        let s = std::str::from_utf8(&optimized)
            .expect("utf8 headers")
            .to_ascii_lowercase();
        for leaked in [
            "x-proxy-provider",
            "x-target-provider",
            "x-service-provider",
            "x-proxy-tier",
            "x-clean-tier",
            "x-proxy-dynamic-clean",
            "x-proxy-clean",
            "x-proxy-round-robin",
            "x-proxy-rr",
            "x-proxy-round_robin",
        ] {
            assert!(!s.contains(leaked), "internal header leaked: {leaked}");
        }
        assert!(s.contains("x-custom-app-header: keep-me"));
    }
}
