//! Tests for SSRF protection and proxy server utility functions.

use proxy_guard::proxy_server::utils::{
    extract_host_from_headers, extract_host_port, extract_proxy_query_from_headers,
    extract_proxy_query_from_socks5_username, find_header_end, is_chunked_transfer_encoding,
    is_client_ip_allowed, is_private_or_restricted, parse_and_validate_ip_allowlist_entry,
    parse_content_length, split_host_port,
};
use proxy_guard::rules_engine::extract_host;
use std::net::IpAddr;

#[test]
fn test_ssrf_protection_blocked_ips() {
    let restricted_ips = [
        // IPv4 Loopback
        "127.0.0.1",
        "127.0.0.2",
        "127.255.255.255",
        // RFC 1918 Private ranges
        "10.0.0.1",
        "10.254.0.1",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.0.1",
        "192.168.1.100",
        // Carrier-Grade NAT (RFC 6598: 100.64.0.0/10)
        "100.64.0.1",
        "100.100.50.1",
        "100.127.255.254",
        // Link-Local (Cloud metadata service)
        "169.254.169.254",
        "169.254.1.1",
        // Broadcast / Current network
        "0.0.0.0",
        "255.255.255.255",
        // Multicast
        "224.0.0.1",
        "239.255.255.250",
        // IPv6 Loopback & Unspecified
        "::1",
        "::",
        // IPv6 Unique Local (fc00::/7)
        "fc00::1",
        "fd12:3456:789a::1",
        // IPv6 Link-Local (fe80::/10)
        "fe80::1",
        // IPv6 Multicast
        "ff02::1",
        // Dual-Stack IPv4-mapped IPv6 (must NOT bypass IPv6 checks!)
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:10.0.0.1",
        "::ffff:192.168.1.1",
        "::ffff:100.64.0.1",
    ];

    for ip_str in restricted_ips {
        let ip: IpAddr = ip_str
            .parse()
            .unwrap_or_else(|_| panic!("Failed to parse {ip_str}"));
        assert!(
            is_private_or_restricted(&ip),
            "SSRF check must BLOCK restricted IP {ip_str}"
        );
    }
}

#[test]
fn test_ssrf_protection_allowed_public_ips() {
    let public_ips = [
        "8.8.8.8",
        "8.8.4.4",
        "1.1.1.1",
        "1.0.0.1",
        "93.184.216.34", // example.com
        "142.250.190.46",
        "2606:4700:4700::1111", // Cloudflare DNS IPv6
        "2001:4860:4860::8888", // Google DNS IPv6
    ];

    for ip_str in public_ips {
        let ip: IpAddr = ip_str
            .parse()
            .unwrap_or_else(|_| panic!("Failed to parse {ip_str}"));
        assert!(
            !is_private_or_restricted(&ip),
            "SSRF check must ALLOW public IP {ip_str}"
        );
    }
}

#[test]
fn test_host_extraction_and_port_formatting() {
    assert_eq!(extract_host("https://example.com/foo/bar"), "example.com");
    assert_eq!(
        extract_host("http://sub.domain.org:8080/query?a=b"),
        "sub.domain.org"
    );
    assert_eq!(extract_host("example.com:443"), "example.com");

    assert_eq!(extract_host_port("example.com", 80), "example.com:80");
    assert_eq!(
        extract_host_port("http://example.com:8080/path", 80),
        "example.com:8080"
    );
    assert_eq!(extract_host_port("1.2.3.4:9000", 80), "1.2.3.4:9000");
}

#[test]
fn test_header_end_detection() {
    let headers_crlf = b"GET / HTTP/1.1\r\nHost: a.com\r\n\r\n";
    assert_eq!(find_header_end(headers_crlf), Some(headers_crlf.len()));
    let headers_lf = b"GET / HTTP/1.1\nHost: a.com\n\n";
    assert_eq!(find_header_end(headers_lf), Some(headers_lf.len()));
    assert_eq!(find_header_end(b"Incomplete header buffer"), None);
}

#[test]
fn test_proxy_query_header_extraction() {
    let headers = "GET / HTTP/1.1\r\n\
        Host: example.com\r\n\
        X-Proxy-Country: US\r\n\
        X-Proxy-Tag: residential\r\n\
        X-Proxy-Session: session-worker-42\r\n\
        X-Proxy-Id: proxy-us-east-1\r\n\r\n";

    let query = extract_proxy_query_from_headers(headers);
    assert_eq!(query.country.as_deref(), Some("US"));
    assert_eq!(query.tag.as_deref(), Some("residential"));
    assert_eq!(query.session_id.as_deref(), Some("session-worker-42"));
    assert_eq!(query.preferred_id.as_deref(), Some("proxy-us-east-1"));

    let empty_headers = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let empty_query = extract_proxy_query_from_headers(empty_headers);
    assert!(empty_query.country.is_none());
    assert!(empty_query.session_id.is_none());
}

#[test]
fn test_extract_host_from_headers() {
    let headers = b"GET /path HTTP/1.1\r\nUser-Agent: bot\r\nHost: shop.example.com\r\n\r\n";
    assert_eq!(
        extract_host_from_headers(headers).as_deref(),
        Some("shop.example.com")
    );

    let headers_with_port = b"GET / HTTP/1.1\r\nHost: api.example.com:8443\r\n\r\n";
    assert_eq!(
        extract_host_from_headers(headers_with_port).as_deref(),
        Some("api.example.com:8443")
    );

    let no_host = b"GET / HTTP/1.1\r\nUser-Agent: bot\r\n\r\n";
    assert!(extract_host_from_headers(no_host).is_none());
}

#[test]
fn test_http_transfer_encoding_and_content_length() {
    let headers = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 42\r\n\r\n";
    assert!(is_chunked_transfer_encoding(headers));
    assert_eq!(parse_content_length(headers), Some(42));

    let standard = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n";
    assert!(!is_chunked_transfer_encoding(standard));
    assert_eq!(parse_content_length(standard), None);
}

#[test]
fn test_ipv6_and_userinfo_host_port_parsing() {
    assert_eq!(extract_host_port("http://[::1]/foo", 80), "[::1]:80");
    assert_eq!(
        extract_host_port("https://[::1]:8443/path", 443),
        "[::1]:8443"
    );
    assert_eq!(
        extract_host_port("http://user:pass@example.com/path", 80),
        "example.com:80"
    );

    assert_eq!(split_host_port("[::1]:443", 80), ("::1", 443));
    assert_eq!(split_host_port("[::1]", 8080), ("::1", 8080));
    assert_eq!(
        split_host_port("example.com:8443", 80),
        ("example.com", 8443)
    );
    assert_eq!(split_host_port("example.com", 80), ("example.com", 80));
}

#[test]
fn test_proxy_authorization_session_priority_over_header() {
    use proxy_guard::proxy_server::utils::{base64_decode, base64_encode};

    // Priority 1: Proxy-Authorization Basic `<pool>:<session_id>:<pass>` overrides X-Proxy-Session
    let b64_pool_sess = base64_encode(b"residential:domain-42:x");
    let headers = format!(
        "CONNECT services.domain.example:443 HTTP/1.1\r\nHost: services.domain.example:443\r\nProxy-Authorization: Basic {b64_pool_sess}\r\nX-Proxy-Session: fallback-hdr\r\n\r\n"
    );
    let q = extract_proxy_query_from_headers(&headers);
    assert_eq!(q.pool.as_deref(), Some("residential"));
    assert_eq!(q.session_id.as_deref(), Some("domain-42"));

    // Priority 1b: Proxy-Authorization Basic `session-<id>:<pass>`
    let b64_sess = base64_encode(b"session-alpha99:x");
    let headers2 = format!(
        "CONNECT app.example:443 HTTP/1.1\r\nProxy-Authorization: Basic {b64_sess}\r\n\r\n"
    );
    let q2 = extract_proxy_query_from_headers(&headers2);
    assert_eq!(q2.session_id.as_deref(), Some("alpha99"));
    assert_eq!(q2.pool, None);

    // Priority 2: X-Proxy-Session when no Proxy-Authorization is present
    let headers3 = "GET http://example.com HTTP/1.1\r\nX-Proxy-Session: hdr-sess-7\r\nX-Proxy-Pool: static_isp_us\r\n\r\n";
    let q3 = extract_proxy_query_from_headers(headers3);
    assert_eq!(q3.session_id.as_deref(), Some("hdr-sess-7"));
    assert_eq!(q3.pool.as_deref(), Some("static_isp_us"));

    // Base64 round-trip sanity
    assert_eq!(
        base64_decode(&b64_sess).as_deref(),
        Some(b"session-alpha99:x".as_slice())
    );
}

#[test]
fn test_v1_18_0_dns_cache_preserves_ssrf_blocking_for_localhost() {
    use proxy_guard::proxy_server::utils::{try_connect_socket, try_connect_target_socket};
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let port = listener.local_addr().expect("local addr").port();

    // Outbound direct target MUST still block loopback via SSRF even through cached DNS ("localhost")
    assert!(try_connect_target_socket(&format!("localhost:{port}")).is_none());
    assert!(try_connect_target_socket(&format!("127.0.0.1:{port}")).is_none());

    // Configured proxy socket (`try_connect_socket`) allows local/Docker proxy with TCP_NODELAY
    let stream = try_connect_socket(&format!("127.0.0.1:{port}"));
    assert!(stream.is_some());
    assert!(stream.unwrap().nodelay().unwrap_or(false));
}

#[test]
fn test_optimize_request_headers_for_target_origin_vs_proxy_form() {
    use proxy_guard::request_optimizer::optimize_request_headers_for_target;

    let raw = b"GET http://example.com/api/data?utm_source=x&ok=1 HTTP/1.1\r\nProxy-Authorization: Basic dXNlcjpwYXNz\r\nProxy-Connection: keep-alive\r\n\r\n";

    // Upstream HTTP/HTTPS proxy receives absolute-form request target (tracking params stripped)
    let via_proxy = String::from_utf8(optimize_request_headers_for_target(raw, true)).unwrap();
    assert!(via_proxy.starts_with("GET http://example.com/api/data?ok=1 HTTP/1.1\r\n"));
    assert!(!via_proxy
        .to_ascii_lowercase()
        .contains("proxy-authorization"));
    assert!(!via_proxy.to_ascii_lowercase().contains("proxy-connection"));

    // Direct / SOCKS5 origin receives origin-form + synthesized Host header
    let direct = String::from_utf8(optimize_request_headers_for_target(raw, false)).unwrap();
    assert!(direct.starts_with("GET /api/data?ok=1 HTTP/1.1\r\n"));
    assert!(direct
        .to_ascii_lowercase()
        .contains("\nhost: example.com\r\n"));
}

#[test]
fn test_proxy_authorization_tilde_country_and_id_routing() {
    use proxy_guard::proxy_server::utils::base64_encode;

    // 1. `<pool>~<CC>~<session>` format
    let b64_tilde = base64_encode(b"surfshark~US~worker1:x");
    let hdr1 =
        format!("CONNECT api.ipify.org HTTP/1.1\r\nProxy-Authorization: Basic {b64_tilde}\r\n\r\n");
    let q1 = extract_proxy_query_from_headers(&hdr1);
    assert_eq!(q1.pool.as_deref(), Some("surfshark"));
    assert_eq!(q1.country.as_deref(), Some("US"));
    assert_eq!(q1.session_id.as_deref(), Some("worker1"));
    assert_eq!(q1.preferred_id, None);

    // 2. `cc-<CC>` and `country-<CC>`
    let b64_cc = base64_encode(b"cc-jp:x");
    let q2 = extract_proxy_query_from_headers(&format!(
        "GET http://example.com/ HTTP/1.1\r\nProxy-Authorization: Basic {b64_cc}\r\n\r\n"
    ));
    assert_eq!(q2.country.as_deref(), Some("JP"));

    // 3. `id-<proxy_id>` containing colons and `%3A` URL escapes
    let b64_id = base64_encode(b"id-us-nyc.prod.surfshark.com:443:user1:x");
    let q3 = extract_proxy_query_from_headers(&format!(
        "CONNECT api.ipify.org:443 HTTP/1.1\r\nProxy-Authorization: Basic {b64_id}\r\n\r\n"
    ));
    assert_eq!(
        q3.preferred_id.as_deref(),
        Some("us-nyc.prod.surfshark.com:443:user1")
    );
    assert_eq!(q3.pool, None);
    assert_eq!(q3.session_id, None);

    let b64_id_esc = base64_encode(b"id-1.2.3.4%3A8080:x");
    let q4 = extract_proxy_query_from_headers(&format!(
        "GET http://example.com/ HTTP/1.1\r\nProxy-Authorization: Basic {b64_id_esc}\r\n\r\n"
    ));
    assert_eq!(q4.preferred_id.as_deref(), Some("1.2.3.4:8080"));

    // 4. `auto` / `default` account treats credentials as unpinned auto-rotation
    let b64_auto = base64_encode(b"auto:x");
    let q5 = extract_proxy_query_from_headers(&format!(
        "CONNECT api.ipify.org:443 HTTP/1.1\r\nProxy-Authorization: Basic {b64_auto}\r\n\r\n"
    ));
    assert_eq!(q5.session_id, None);
    assert_eq!(q5.pool, None);
    assert_eq!(q5.preferred_id, None);

    // 5. Bare 2-letter ISO country account (`http://us:x@host:3128`) routes by country
    let b64_us = base64_encode(b"us:x");
    let q6 = extract_proxy_query_from_headers(&format!(
        "CONNECT api.ipify.org:443 HTTP/1.1\r\nProxy-Authorization: Basic {b64_us}\r\n\r\n"
    ));
    assert_eq!(q6.country.as_deref(), Some("US"));
    assert_eq!(q6.session_id, None);
}

#[test]
fn test_verify_proxy_auth_header_handles_colons_and_rejects_invalid() {
    use proxy_guard::proxy_server::utils::{base64_encode, verify_proxy_auth_header};

    let b64_ok = base64_encode(b"auto:MySecret!123");
    assert!(verify_proxy_auth_header(
        &format!("CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: Basic {b64_ok}\r\n\r\n"),
        "MySecret!123"
    ));

    // Supports colon-containing `id-<proxy_id>` accounts
    let b64_id = base64_encode(b"id-us-nyc.prod.surfshark.com:443:u1:MySecret!123");
    assert!(verify_proxy_auth_header(
        &format!("GET http://example.com/ HTTP/1.1\r\nproxy-authorization: basic {b64_id}\r\n\r\n"),
        "MySecret!123"
    ));

    // Supports passwords containing colons
    let b64_colon_pw = base64_encode(b"surfshark~US~s1:pass:with:colon");
    assert!(verify_proxy_auth_header(
        &format!(
            "GET http://example.com/ HTTP/1.1\r\nProxy-Authorization: Basic {b64_colon_pw}\r\n\r\n"
        ),
        "pass:with:colon"
    ));

    // Rejects wrong password, empty username, non-Basic auth, and missing header
    let b64_wrong = base64_encode(b"auto:WrongPass");
    assert!(!verify_proxy_auth_header(
        &format!(
            "CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: Basic {b64_wrong}\r\n\r\n"
        ),
        "MySecret!123"
    ));
    let b64_empty_user = base64_encode(b":MySecret!123");
    assert!(!verify_proxy_auth_header(
        &format!("CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: Basic {b64_empty_user}\r\n\r\n"),
        "MySecret!123"
    ));
    assert!(!verify_proxy_auth_header(
        "CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: Bearer abc\r\n\r\n",
        "MySecret!123"
    ));
    assert!(!verify_proxy_auth_header(
        "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
        "MySecret!123"
    ));
}

#[test]
fn test_socks5_username_routing_parser() {
    // 1. `id-<id>` preserves `:port` and `:user` colons and unescapes `%3A`
    let q_id = extract_proxy_query_from_socks5_username("id-us-nyc.prod.surfshark.com:443:user1");
    assert_eq!(
        q_id.preferred_id.as_deref(),
        Some("us-nyc.prod.surfshark.com:443:user1")
    );
    assert_eq!(q_id.pool, None);
    assert_eq!(q_id.country, None);
    assert_eq!(q_id.session_id, None);

    let q_id_esc = extract_proxy_query_from_socks5_username("id-1.2.3.4%3A8080");
    assert_eq!(q_id_esc.preferred_id.as_deref(), Some("1.2.3.4:8080"));
    let q_id_esc_lower = extract_proxy_query_from_socks5_username("id-1.2.3.4%3a8080");
    assert_eq!(q_id_esc_lower.preferred_id.as_deref(), Some("1.2.3.4:8080"));

    // 2. `<pool>~<CC>~<session>` with full or partial segments
    let q_tilde = extract_proxy_query_from_socks5_username("surfshark~US~worker1");
    assert_eq!(q_tilde.pool.as_deref(), Some("surfshark"));
    assert_eq!(q_tilde.country.as_deref(), Some("US"));
    assert_eq!(q_tilde.session_id.as_deref(), Some("worker1"));
    assert_eq!(q_tilde.preferred_id, None);

    let q_cc_only = extract_proxy_query_from_socks5_username("~us~");
    assert_eq!(q_cc_only.pool, None);
    assert_eq!(q_cc_only.country.as_deref(), Some("US"));
    assert_eq!(q_cc_only.session_id, None);

    let q_pool_sess = extract_proxy_query_from_socks5_username("pool~~sess2");
    assert_eq!(q_pool_sess.pool.as_deref(), Some("pool"));
    assert_eq!(q_pool_sess.country, None);
    assert_eq!(q_pool_sess.session_id.as_deref(), Some("sess2"));

    // 3. `cc-<CC>` and `country-<CC>`
    let q_cc = extract_proxy_query_from_socks5_username("cc-jp");
    assert_eq!(q_cc.country.as_deref(), Some("JP"));
    let q_country = extract_proxy_query_from_socks5_username("country-de");
    assert_eq!(q_country.country.as_deref(), Some("DE"));

    // 4. `session-<id>`
    let q_sess = extract_proxy_query_from_socks5_username("session-alpha99");
    assert_eq!(q_sess.session_id.as_deref(), Some("alpha99"));
    assert_eq!(q_sess.pool, None);

    // 5. `auto`, `default`, and empty usernames return default unpinned query
    for unpinned in ["auto", "AUTO", "default", "", "   "] {
        let q = extract_proxy_query_from_socks5_username(unpinned);
        assert_eq!(q.pool, None, "input={unpinned:?}");
        assert_eq!(q.country, None, "input={unpinned:?}");
        assert_eq!(q.session_id, None, "input={unpinned:?}");
        assert_eq!(q.preferred_id, None, "input={unpinned:?}");
    }

    // 6. Bare 2-letter ISO code routes by country
    let q_iso = extract_proxy_query_from_socks5_username("us");
    assert_eq!(q_iso.country.as_deref(), Some("US"));
    assert_eq!(q_iso.session_id, None);

    // 7. Plain session ID
    let q_plain = extract_proxy_query_from_socks5_username("worker-42");
    assert_eq!(q_plain.session_id.as_deref(), Some("worker-42"));
    assert_eq!(q_plain.country, None);
    assert_eq!(q_plain.pool, None);
}

#[test]
fn test_ip_allowlist_parsing_and_cidr_matching() {
    // Valid exact IPv4 / IPv6 and CIDR entries
    assert_eq!(
        parse_and_validate_ip_allowlist_entry(" 127.0.0.1 ").as_deref(),
        Ok("127.0.0.1")
    );
    assert_eq!(
        parse_and_validate_ip_allowlist_entry("10.0.0.0/8").as_deref(),
        Ok("10.0.0.0/8")
    );
    assert_eq!(
        parse_and_validate_ip_allowlist_entry("192.168.1.0/24").as_deref(),
        Ok("192.168.1.0/24")
    );
    assert_eq!(
        parse_and_validate_ip_allowlist_entry("198.51.100.7/32").as_deref(),
        Ok("198.51.100.7/32")
    );
    assert_eq!(
        parse_and_validate_ip_allowlist_entry("2001:db8::/32").as_deref(),
        Ok("2001:db8::/32")
    );
    assert_eq!(
        parse_and_validate_ip_allowlist_entry("::1").as_deref(),
        Ok("::1")
    );

    // Invalid entries must fail closed
    for invalid in [
        "",
        "   ",
        "not-an-ip",
        "10.0.0.0/33",
        "2001:db8::/129",
        "10.0.0.1/-1",
        "10.0.0.1/abc",
        "127.0.0.1 8.8.8.8",
    ] {
        assert!(
            parse_and_validate_ip_allowlist_entry(invalid).is_err(),
            "Expected invalid entry to be rejected: {invalid:?}"
        );
    }

    // Empty allowlist allows all peers
    let ip_v4: IpAddr = "203.0.113.5".parse().expect("valid ipv4");
    assert!(is_client_ip_allowed(ip_v4, &[]));

    let rules = vec![
        "127.0.0.1".to_string(),
        "10.0.0.0/8".to_string(),
        "192.168.1.0/24".to_string(),
        "198.51.100.42/32".to_string(),
        "2001:db8::/32".to_string(),
        "::1".to_string(),
    ];

    for allowed in [
        "127.0.0.1",
        "10.0.0.1",
        "10.255.255.254",
        "192.168.1.1",
        "192.168.1.254",
        "198.51.100.42",
        "2001:db8::1",
        "2001:db8:abcd::42",
        "::1",
        // IPv4-mapped IPv6 peers must match IPv4 exact & CIDR rules cleanly
        "::ffff:127.0.0.1",
        "::ffff:10.42.0.1",
        "::ffff:192.168.1.99",
    ] {
        let ip: IpAddr = allowed.parse().expect("parse allowed ip");
        assert!(
            is_client_ip_allowed(ip, &rules),
            "Expected IP {allowed} to be allowed"
        );
    }

    for denied in [
        "127.0.0.2",
        "11.0.0.1",
        "192.168.2.1",
        "198.51.100.43",
        "2001:db9::1",
        "::ffff:192.168.2.1",
    ] {
        let ip: IpAddr = denied.parse().expect("parse denied ip");
        assert!(
            !is_client_ip_allowed(ip, &rules),
            "Expected IP {denied} to be denied"
        );
    }
}

#[test]
fn test_dynamic_clean_header_and_username_routing() {
    let q_hdr = extract_proxy_query_from_headers(
        "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nX-Proxy-Dynamic-Clean: true\r\nX-Proxy-Country: US\r\nX-Proxy-Provider: Domain\r\n\r\n",
    );
    assert!(q_hdr.dynamic_clean);
    assert_eq!(q_hdr.country.as_deref(), Some("US"));
    assert_eq!(q_hdr.provider.as_deref(), Some("domain"));

    let b64_clean = proxy_guard::proxy_server::utils::base64_encode(b"~JP~worker1~clean:secret");
    let q_auth = extract_proxy_query_from_headers(&format!(
        "CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: Basic {b64_clean}\r\n\r\n"
    ));
    assert!(q_auth.dynamic_clean);
    assert_eq!(q_auth.pool, None);
    assert_eq!(q_auth.country.as_deref(), Some("JP"));
    assert_eq!(q_auth.session_id.as_deref(), Some("worker1"));

    let q_socks_plain = extract_proxy_query_from_socks5_username("clean");
    assert!(q_socks_plain.dynamic_clean);
    assert_eq!(q_socks_plain.pool, None);

    let q_socks_cc = extract_proxy_query_from_socks5_username("clean-de");
    assert!(q_socks_cc.dynamic_clean);
    assert_eq!(q_socks_cc.country.as_deref(), Some("DE"));

    // 4-segment + ~clean extracts trailing provider while preserving `~` inside session_id
    let q_socks_flag =
        extract_proxy_query_from_socks5_username("residential~US~worker~east~domain~clean");
    assert!(q_socks_flag.dynamic_clean);
    assert_eq!(q_socks_flag.pool.as_deref(), Some("residential"));
    assert_eq!(q_socks_flag.country.as_deref(), Some("US"));
    assert_eq!(q_socks_flag.session_id.as_deref(), Some("worker~east"));
    assert_eq!(q_socks_flag.provider.as_deref(), Some("domain"));

    // Preserves literal pool name `clean` when Dynamic Clean suffix is not set
    let q_literal_pool = extract_proxy_query_from_socks5_username("clean~US~s1");
    assert!(!q_literal_pool.dynamic_clean);
    assert_eq!(q_literal_pool.pool.as_deref(), Some("clean"));
    assert_eq!(q_literal_pool.country.as_deref(), Some("US"));
    assert_eq!(q_literal_pool.session_id.as_deref(), Some("s1"));
}

#[test]
fn test_provider_routing_and_domain_inference() {
    use proxy_guard::domain::{infer_provider_from_host, is_shared_captcha_host};

    // 4-segment without ~clean
    let q_4seg = extract_proxy_query_from_socks5_username("~US~worker1~Domain");
    assert!(!q_4seg.dynamic_clean);
    assert_eq!(q_4seg.pool, None);
    assert_eq!(q_4seg.country.as_deref(), Some("US"));
    assert_eq!(q_4seg.session_id.as_deref(), Some("worker1"));
    assert_eq!(q_4seg.provider.as_deref(), Some("domain"));

    // 5-segment with ~clean over HTTP Proxy-Authorization
    let b64_5seg =
        proxy_guard::proxy_server::utils::base64_encode(b"static_ip~GB~w1~muse~clean:pw");
    let q_http_5seg = extract_proxy_query_from_headers(&format!(
        "CONNECT api.app.example:443 HTTP/1.1\r\nProxy-Authorization: Basic {b64_5seg}\r\n\r\n"
    ));
    assert!(q_http_5seg.dynamic_clean);
    assert_eq!(q_http_5seg.pool.as_deref(), Some("static_ip"));
    assert_eq!(q_http_5seg.country.as_deref(), Some("GB"));
    assert_eq!(q_http_5seg.session_id.as_deref(), Some("w1"));
    assert_eq!(q_http_5seg.provider.as_deref(), Some("muse"));

    // Short prefix clean-{CC}-{provider}
    let q_short = extract_proxy_query_from_socks5_username("clean-US-muse");
    assert!(q_short.dynamic_clean);
    assert_eq!(q_short.country.as_deref(), Some("US"));
    assert_eq!(q_short.provider.as_deref(), Some("muse"));

    let q_short2 = extract_proxy_query_from_socks5_username("dynamic_clean-gb-domain");
    assert!(q_short2.dynamic_clean);
    assert_eq!(q_short2.country.as_deref(), Some("GB"));
    assert_eq!(q_short2.provider.as_deref(), Some("domain"));

    // Domain inference (zero-copy Cow::Borrowed for lowercase, owned for uppercase)
    assert_eq!(
        infer_provider_from_host("services.domain.example:443").as_deref(),
        Some("domain")
    );
    assert_eq!(
        infer_provider_from_host("API.APP.EXAMPLE:443").as_deref(),
        Some("muse")
    );
    assert_eq!(
        infer_provider_from_host("graph.facebook.com:443").as_deref(),
        Some("meta")
    );
    assert_eq!(
        infer_provider_from_host("auth.meta.com:443").as_deref(),
        Some("meta")
    );
    assert_eq!(
        infer_provider_from_host("js.stripe.com:443").as_deref(),
        Some("stripe")
    );
    assert_eq!(
        infer_provider_from_host("shop.example.co.uk:443").as_deref(),
        Some("example")
    );
    assert_eq!(infer_provider_from_host("127.0.0.1:8080"), None);
    assert_eq!(infer_provider_from_host("[::1]:443"), None);

    // Shared CAPTCHA host detection
    assert!(is_shared_captcha_host("challenges.cloudflare.com:443"));
    assert!(is_shared_captcha_host(
        "brunhild.challenges.cloudflare.com:443"
    ));
    assert!(is_shared_captcha_host("newassets.hcaptcha.com:443"));
    assert!(is_shared_captcha_host("www.recaptcha.net:443"));
    assert!(!is_shared_captcha_host("services.domain.example:443"));
}

#[test]
fn test_regression_ssrf_url_host_cache_and_mcp_fixes() {
    use proxy_guard::domain::{PatternType, ResourceType, Rule, RuleAction, RuleCategory};
    use proxy_guard::handlers::handle_request;
    use proxy_guard::http_cache::{CacheLookup, HttpCacheConfig, HttpResponseCache};
    use proxy_guard::mcp::handle_mcp_tool_request;
    use proxy_guard::ports::ProxyPoolManagementPort;
    use proxy_guard::proxy_pool::ProxyPool;
    use proxy_guard::proxy_server::probe::validate_probe_target_url;
    use proxy_guard::proxy_server::utils::{base64_decode, is_private_or_restricted};
    use proxy_guard::request_optimizer::{count_stripped_params, strip_tracking_params_from_url};
    use proxy_guard::rules_engine::{extract_host, RulesEngine};
    use proxy_guard::service::ProxyGuardService;
    use proxy_guard::storage::FileStorageAdapter;
    use std::net::IpAddr;
    use std::sync::Arc;

    // 1. extract_host & RulesEngine bypass protections (userinfo @, ?query, #fragment, trailing dot, IPv6)
    assert_eq!(
        extract_host("http://api.ipify.org?format=json"),
        "api.ipify.org"
    );
    assert_eq!(extract_host("http://api.ipify.org#frag"), "api.ipify.org");
    assert_eq!(
        extract_host("https://safe.example.com:443@www.google-analytics.com/analytics.js"),
        "www.google-analytics.com"
    );
    assert_eq!(
        extract_host("https://www.google-analytics.com./collect"),
        "www.google-analytics.com"
    );
    assert_eq!(
        extract_host("http://[2001:4860:4860::8888]:8080/test"),
        "2001:4860:4860::8888"
    );

    let engine = RulesEngine::with_builtin_rules();
    assert!(
        engine
            .evaluate(
                "https://safe.com@www.google-analytics.com/analytics.js",
                "GET",
                None
            )
            .is_blocked(),
        "userinfo@ must not bypass domain blocking rules"
    );
    assert!(
        engine
            .evaluate(
                "https://www.google-analytics.com./analytics.js",
                "GET",
                None
            )
            .is_blocked(),
        "trailing FQDN dot must not bypass domain blocking rules"
    );
    assert_eq!(
        ResourceType::infer("https://cdn.example.com/video.mp4#t=10", None),
        ResourceType::MediaVideo
    );
    let ext_rule = Rule::new(
        "r_mp4",
        "Block MP4",
        RuleCategory::HeavyMedia,
        PatternType::Extension,
        ".mp4",
        RuleAction::Block204,
        100,
        "test",
    );
    assert!(ext_rule.matches(
        "cdn.example.com.",
        "https://cdn.example.com./clip.mp4#autoplay"
    ));

    // 2. validate_probe_target_url SSRF & HTTP request-line injection protections
    assert!(validate_probe_target_url("http://1.1.1.1/foo bar").is_err());
    assert!(validate_probe_target_url("http://localhost./admin").is_err());
    assert!(
        validate_probe_target_url("http://metadata.google.internal./computeMetadata/v1/").is_err()
    );
    assert!(validate_probe_target_url("http://localhost?@1.1.1.1/").is_err());
    let (_, host, port, pq) =
        validate_probe_target_url("http://user:fake@1.1.1.1:8080/ip?format=json#frag")
            .expect("valid public probe url");
    assert_eq!(host, "1.1.1.1");
    assert_eq!(port, 8080);
    assert_eq!(pq, "/ip?format=json");

    // 3. Expanded restricted IPv4/IPv6 SSRF ranges
    for blocked_ip in [
        "240.0.0.1",
        "198.18.0.1",
        "198.19.255.254",
        "::127.0.0.1",
        "64:ff9b::127.0.0.1",
        "64:ff9b::169.254.169.254",
        "2001:db8::1",
    ] {
        let ip: IpAddr = blocked_ip.parse().expect("ip parse");
        assert!(
            is_private_or_restricted(&ip),
            "Expected {blocked_ip} to be restricted"
        );
    }

    // 4. Strict RFC 4648 base64_decode padding
    assert!(base64_decode("YWJj").is_some());
    assert!(base64_decode("YWI=").is_some());
    assert!(base64_decode("YQ==").is_some());
    assert!(
        base64_decode("YQ=A").is_none(),
        "AB=C invalid padding must be rejected"
    );
    assert!(
        base64_decode("YWI=YWJj").is_none(),
        "mid-stream padding must be rejected"
    );

    // 5. request_optimizer #fragment preservation
    assert_eq!(
        strip_tracking_params_from_url("https://example.com/p?id=7&utm_source=x#sec-2"),
        "https://example.com/p?id=7#sec-2"
    );
    assert_eq!(
        strip_tracking_params_from_url("https://example.com/p?utm_source=x#sec-2"),
        "https://example.com/p#sec-2"
    );
    assert_eq!(
        count_stripped_params("https://example.com/p?utm_source=x#utm_medium=y"),
        1
    );

    // 6. HttpResponseCache: api.ipify.org?format=json blocked, auth scoping, Vary: *, truncated body rejected
    let cache = HttpResponseCache::new(HttpCacheConfig {
        enabled: true,
        auth_whitelisted_domains: vec!["orgsearch.domain.example".to_string()],
        ..Default::default()
    });
    assert!(
        !cache.is_request_cacheable(
            "GET",
            "http://api.ipify.org?format=json",
            b"GET http://api.ipify.org?format=json HTTP/1.1
Host: api.ipify.org

"
        ),
        "api.ipify.org without slash before ? must never be cacheable"
    );
    assert!(
        !cache.is_request_cacheable(
            "GET",
            "http://cdn.jsdelivr.net/a.js",
            b"GET http://cdn.jsdelivr.net/a.js HTTP/1.1
Cache-Control: no-cache

"
        ),
        "Request Cache-Control: no-cache must bypass cache"
    );
    let k_user_a = HttpResponseCache::cache_key_for_request(
        "GET",
        "http://orgsearch.domain.example/items",
        b"GET /items HTTP/1.1
Authorization: Bearer token_A

",
    );
    let k_user_b = HttpResponseCache::cache_key_for_request(
        "GET",
        "http://orgsearch.domain.example/items",
        b"GET /items HTTP/1.1
Authorization: Bearer token_B

",
    );
    assert_ne!(
        k_user_a, k_user_b,
        "Distinct Authorization tokens must never share a cache key"
    );
    assert!(
        !cache.store(
            "GET:http://cdn.jsdelivr.net/trunc.js",
            "http://cdn.jsdelivr.net/trunc.js",
            b"HTTP/1.1 200 OK
Content-Length: 50

short"
        ),
        "Truncated response shorter than Content-Length must not be cached"
    );
    assert!(
        !cache.store(
            "GET:http://cdn.jsdelivr.net/vary.js",
            "http://cdn.jsdelivr.net/vary.js",
            b"HTTP/1.1 200 OK
Vary: *
Content-Length: 2

ok"
        ),
        "Vary: * response must not be cached"
    );
    assert!(matches!(cache.lookup(&k_user_a), CacheLookup::Miss));

    // 7. MCP chat/list_models JSON unwrapping + mask_credentials + HAR optimize_flow + header case-insensitivity
    let temp_dir = std::env::temp_dir().join(format!("pg_mcp_reg_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let storage = Arc::new(FileStorageAdapter::new(&temp_dir));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&storage) as Arc<_>,
        proxy_guard::domain::ProxyRotationStrategy::RoundRobin,
    ));
    let service = ProxyGuardService::new(
        Arc::clone(&storage) as Arc<_>,
        Arc::clone(&storage) as Arc<_>,
        pool,
        3.5,
    );
    service
        .add_proxy(
            proxy_guard::domain::UpstreamProxy::parse(
                "http://secretuser:secretpass@198.51.100.10:8080",
                None,
                Some("US"),
                None,
            )
            .expect("parse proxy"),
        )
        .expect("add proxy");

    let chat_mcp = handle_mcp_tool_request(
        "chat",
        &serde_json::json!({"messages": [{"role": "user", "content": "status"}]}),
        &service,
    );
    let chat_text = chat_mcp["content"][0]["text"].as_str().expect("mcp text");
    let chat_parsed: serde_json::Value = serde_json::from_str(chat_text).expect("valid json");
    assert!(
        chat_parsed.get("reply").and_then(|v| v.as_str()).is_some(),
        "got {chat_parsed}"
    );

    let models_mcp = handle_mcp_tool_request("list_models", &serde_json::json!({}), &service);
    let models_parsed: serde_json::Value =
        serde_json::from_str(models_mcp["content"][0]["text"].as_str().expect("text"))
            .expect("valid models json");
    assert!(models_parsed
        .get("data")
        .and_then(|v| v.as_array())
        .is_some());

    let masked_next = handle_request(
        serde_json::json!({
            "method": "GET",
            "path": "/proxies/next?mask_credentials=true",
            "headers": {"Accept": "application/json"}
        }),
        &service,
    );
    let masked_body = masked_next["body"].as_str().expect("body");
    assert!(
        !masked_body.contains("secretpass"),
        "mask_credentials=true leaked password: {masked_body}"
    );

    let har_opt = handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/optimize-flow",
            "body": {
                "requests": [
                    {
                        "request": { "method": "GET", "url": "https://www.google-analytics.com/analytics.js" },
                        "response": { "bodySize": 45000 }
                    }
                ]
            }
        }),
        &service,
    );
    let har_parsed: serde_json::Value =
        serde_json::from_str(har_opt["body"].as_str().expect("har body")).expect("har json");
    assert_eq!(har_parsed["total_flow_requests"], 1);
    assert_eq!(har_parsed["blocked_requests"], 1);

    let mcp_via_upper_hdr = handle_request(
        serde_json::json!({
            "method": "POST",
            "path": "/mcp",
            "headers": {"X-MCP-Tool": "get_metrics"},
            "body": {}
        }),
        &service,
    );
    assert_eq!(mcp_via_upper_hdr["status"], 200);

    // Default probe-mode /proxies/range-check must also block loopback and trailing-dot internal hosts
    for blocked_url in ["http://127.0.0.1:8080", "http://localhost.:8080"] {
        let rc = handle_request(
            serde_json::json!({
                "method": "POST",
                "path": "/proxies/range-check",
                "body": { "url": blocked_url }
            }),
            &service,
        );
        assert_eq!(rc["status"], 200);
        let rc_json: serde_json::Value =
            serde_json::from_str(rc["body"].as_str().expect("rc body")).expect("rc json");
        assert_eq!(
            rc_json["healthy_count"], 0,
            "{blocked_url} must be SSRF-blocked"
        );
        let err_str = rc_json["results"][0]["error"].as_str().unwrap_or("");
        assert!(
            err_str.contains("SSRF"),
            "{blocked_url} expected SSRF error, got: {err_str}"
        );
    }

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_round_robin_header_and_username_routing() {
    let q_hdr = extract_proxy_query_from_headers(
        "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nX-Proxy-Round-Robin: true\r\nX-Proxy-Country: US\r\nX-Proxy-Provider: Meta\r\n\r\n",
    );
    assert!(q_hdr.round_robin);
    assert_eq!(q_hdr.country.as_deref(), Some("US"));
    assert_eq!(q_hdr.provider.as_deref(), Some("meta"));

    let q_hdr_rr = extract_proxy_query_from_headers(
        "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nX-Proxy-RR: 1\r\n\r\n",
    );
    assert!(q_hdr_rr.round_robin);

    let b64_rr = proxy_guard::proxy_server::utils::base64_encode(b"rr:secret");
    let q_auth_plain = extract_proxy_query_from_headers(&format!(
        "CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: Basic {b64_rr}\r\n\r\n"
    ));
    assert!(q_auth_plain.round_robin);
    assert_eq!(q_auth_plain.session_id, None);

    let b64_rr_tilde = proxy_guard::proxy_server::utils::base64_encode(b"~JP~worker1~rr:secret");
    let q_auth_tilde = extract_proxy_query_from_headers(&format!(
        "CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: Basic {b64_rr_tilde}\r\n\r\n"
    ));
    assert!(q_auth_tilde.round_robin);
    assert_eq!(q_auth_tilde.pool, None);
    assert_eq!(q_auth_tilde.country.as_deref(), Some("JP"));
    assert_eq!(q_auth_tilde.session_id.as_deref(), Some("worker1"));

    for plain_tok in ["rr", "round_robin", "roundrobin", "round-robin"] {
        let q = extract_proxy_query_from_socks5_username(plain_tok);
        assert!(q.round_robin, "{plain_tok} should activate round_robin");
        assert_eq!(
            q.session_id, None,
            "{plain_tok} must not be treated as session_id"
        );
    }

    let q_socks_cc = extract_proxy_query_from_socks5_username("rr-de");
    assert!(q_socks_cc.round_robin);
    assert_eq!(q_socks_cc.country.as_deref(), Some("DE"));

    let q_socks_prov = extract_proxy_query_from_socks5_username("round_robin-gb-domain");
    assert!(q_socks_prov.round_robin);
    assert_eq!(q_socks_prov.country.as_deref(), Some("GB"));
    assert_eq!(q_socks_prov.provider.as_deref(), Some("domain"));

    let q_socks_5seg =
        extract_proxy_query_from_socks5_username("residential~US~worker~east~domain~rr");
    assert!(q_socks_5seg.round_robin);
    assert_eq!(q_socks_5seg.pool.as_deref(), Some("residential"));
    assert_eq!(q_socks_5seg.country.as_deref(), Some("US"));
    assert_eq!(q_socks_5seg.session_id.as_deref(), Some("worker~east"));
    assert_eq!(q_socks_5seg.provider.as_deref(), Some("domain"));

    // Prefixed cc-<CC>-<provider>, country-<CC>-<provider>, provider-<provider>, prov-<provider>
    let q_cc_prov = extract_proxy_query_from_socks5_username("cc-us-Meta");
    assert_eq!(q_cc_prov.country.as_deref(), Some("US"));
    assert_eq!(q_cc_prov.provider.as_deref(), Some("meta"));

    let q_country_prov = extract_proxy_query_from_socks5_username("country-jp-Domain");
    assert_eq!(q_country_prov.country.as_deref(), Some("JP"));
    assert_eq!(q_country_prov.provider.as_deref(), Some("domain"));

    let q_prov_only = extract_proxy_query_from_socks5_username("provider-Muse");
    assert_eq!(q_prov_only.provider.as_deref(), Some("muse"));
    assert!(q_prov_only.session_id.is_none());

    let q_prov_short = extract_proxy_query_from_socks5_username("prov-Domain");
    assert_eq!(q_prov_short.provider.as_deref(), Some("domain"));
    assert!(q_prov_short.session_id.is_none());
}
