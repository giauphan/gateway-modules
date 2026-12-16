//! Integration & Regression Suite for v1.67.0 Auto-Region Proxy Addition & Region-Only Routing.
//!
//! Verifies:
//! 1. Verbatim parsing of pasted `curl --proxy-insecure -x "https://u658:xxxx-c@na1.px.enzonic.com:21403" ... <= na1`
//!    and `eu1.px.enzonic.com:21403 ... <= eu1` commands, plain regional URLs, range expressions,
//!    inline `#region:NA` / `#eu1` fragments, and structured JSON payloads (`region`, `region_only`, `auto_region`).
//! 2. Strict region-only routing invariant: regional proxies (`is_region_only() == true`) MUST NEVER
//!    be selected when a request specifies a fixed `country` (across all strategies, `preferred_id`,
//!    sticky sessions, active lease affinity, HTTP `X-Proxy-Country`, and SOCKS5 username routing).
//! 3. Full eligibility when `country` is NOT selected (`country: None`, `""`, `"auto"`, `"*"`),
//!    both globally and when filtered by `region` (`NA`, `EU`, `na1`, `eu1`, `X-Proxy-Region`, `region-NA`, `~region-EU~`).
//! 4. Fixed-credential safety: `u658` on `*.enzonic.com` is never mutated with `-cc-` or `-sessid-`.
//! 5. Live TCP `:3128` Module Proxy data-plane over both HTTP and SOCKS5 (RFC 1928/1929).

use proxy_guard::domain::{
    extract_exit_country_and_region_from_body, infer_provider_host_region, normalize_region_code,
    parse_proxy_input_with_mode, ProxyProtocol, ProxyRotationStrategy, ProxySelectionQuery,
    UpstreamProxy,
};
use proxy_guard::handlers::handle_request;
use proxy_guard::ports::ProxyPoolManagementPort;
use proxy_guard::proxy_pool::ProxyPool;
use proxy_guard::proxy_server::auth_routing::{
    extract_proxy_query_from_headers, extract_proxy_query_from_socks5_username,
};
use proxy_guard::proxy_server::utils::base64_encode;
use proxy_guard::proxy_server::ProxyServer;
use proxy_guard::service::ProxyGuardService;
use proxy_guard::storage::FileStorageAdapter;
use proxy_guard::ui::render_dashboard_html;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

fn make_temp_service(
    tag: &str,
    strategy: ProxyRotationStrategy,
) -> (PathBuf, Arc<ProxyGuardService>) {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("pg_v167_{tag}_{}_{nonce}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let storage = Arc::new(FileStorageAdapter::new(&dir));
    let pool = Arc::new(ProxyPool::new(Arc::clone(&storage) as Arc<_>, strategy));
    let service = Arc::new(ProxyGuardService::new(
        Arc::clone(&storage) as Arc<_>,
        Arc::clone(&storage) as Arc<_>,
        pool,
        3.5,
    ));
    (dir, service)
}

#[test]
fn test_verbatim_user_curl_enzonic_na1_and_eu1_parsing_and_credential_safety() {
    let curl_na1 = r#"curl -s --max-time 10 --proxy-insecure -x "https://u658:xxxx-c@na1.px.enzonic.com:21403" https://ifconfig.me <= na1"#;
    let curl_eu1 = r#"curl -v --max-time 10 --proxy-insecure -x "https://u658:xxxx-c@eu1.px.enzonic.com:21403" https://proxy.enzonic.com/api/app/v1/ip <= eu1"#;

    let na = UpstreamProxy::parse(curl_na1, None, None, None).expect("parse curl na1");
    assert_eq!(na.protocol, ProxyProtocol::Https);
    assert_eq!(na.host, "na1.px.enzonic.com");
    assert_eq!(na.port, 21403);
    assert_eq!(na.country, None);
    assert_eq!(na.region.as_deref(), Some("NA"));
    assert!(na.region_only);
    assert!(na.is_region_only());
    assert_eq!(na.effective_region(), Some("NA"));
    assert_eq!(
        na.pool_name, None,
        "region marker must not pollute pool_name"
    );
    let na_auth = na.auth.as_ref().expect("na auth");
    assert_eq!(na_auth.username, "u658");
    assert_eq!(na_auth.password, "xxxx-c");
    assert!(!na.supports_cc_username_suffix());
    assert!(na.adapt_country("US").is_none());

    let sticky_na = na.with_sticky_session_for("worker42", None);
    assert_eq!(
        sticky_na.auth.as_ref().map(|a| a.username.as_str()),
        Some("u658"),
        "fixed-credential regional gateway must never get -sessid- appended"
    );

    let eu = UpstreamProxy::parse(curl_eu1, None, None, None).expect("parse curl eu1");
    assert_eq!(eu.protocol, ProxyProtocol::Https);
    assert_eq!(eu.host, "eu1.px.enzonic.com");
    assert_eq!(eu.port, 21403);
    assert_eq!(eu.country, None);
    assert_eq!(eu.region.as_deref(), Some("EU"));
    assert!(eu.is_region_only());
    assert_eq!(eu.effective_region(), Some("EU"));
    assert_eq!(eu.pool_name, None);

    // Hostname auto-detection without `<= na1` annotation or inline tags
    let auto_host = UpstreamProxy::parse(
        "https://u658:xxxx-c@na1.px.enzonic.com:21403",
        None,
        None,
        None,
    )
    .expect("parse bare na1 url");
    assert_eq!(auto_host.country, None);
    assert_eq!(auto_host.region.as_deref(), Some("NA"));
    assert!(auto_host.is_region_only());

    // Group range expression auto-detects region too
    let grouped = parse_proxy_input_with_mode(
        &json!({
            "protocol": "https",
            "server_address": "na[1-2].px.enzonic.com",
            "port": 21403,
            "account": "u658",
            "password": "xxxx-c",
            "group_proxy": true
        }),
        true,
    )
    .expect("parse group regional proxy");
    assert_eq!(grouped.len(), 1);
    assert_eq!(grouped[0].group_size(), 2);
    assert_eq!(grouped[0].country, None);
    assert_eq!(grouped[0].region.as_deref(), Some("NA"));
    assert!(grouped[0].is_region_only());

    // Auth enforcement on *.enzonic.com prevents unauthenticated HTTP 407 entries
    let unauthed = UpstreamProxy::parse_from_json(&json!("https://na1.px.enzonic.com:21403"));
    assert!(
        unauthed.is_err(),
        "enzonic.com without credentials must fail persistence validation"
    );

    assert_eq!(infer_provider_host_region("ap1.px.enzonic.com"), Some("AS"));
    assert_eq!(
        infer_provider_host_region("us-nyc.prod.surfshark.com"),
        None,
        "fixed-country Surfshark host must remain country-inferred, not region-only"
    );
    assert_eq!(normalize_region_code("<= na1"), Some("NA"));
    assert_eq!(normalize_region_code("eu1"), Some("EU"));
}

#[test]
fn test_region_only_proxies_excluded_when_country_selected_across_all_strategies() {
    let (dir, service) = make_temp_service("strict_exclusion", ProxyRotationStrategy::RoundRobin);

    let na = UpstreamProxy::parse(
        r#"curl -s --max-time 10 --proxy-insecure -x "https://u658:xxxx-c@na1.px.enzonic.com:21403" https://ifconfig.me <= na1"#,
        Some("Enzonic NA1"),
        None,
        None,
    )
    .expect("na1");
    let eu = UpstreamProxy::parse(
        r#"curl -v --max-time 10 --proxy-insecure -x "https://u658:xxxx-c@eu1.px.enzonic.com:21403" https://proxy.enzonic.com/api/app/v1/ip <= eu1"#,
        Some("Enzonic EU1"),
        None,
        None,
    )
    .expect("eu1");
    let na_id = service.add_proxy(na).expect("add na1");
    let eu_id = service.add_proxy(eu).expect("add eu1");

    let all_strategies = [
        ProxyRotationStrategy::RoundRobin,
        ProxyRotationStrategy::StickySession,
        ProxyRotationStrategy::LowestFailures,
        ProxyRotationStrategy::Random,
        ProxyRotationStrategy::DynamicClean,
        ProxyRotationStrategy::CleanStrict,
        ProxyRotationStrategy::CostBandit,
        ProxyRotationStrategy::P2cPeakEwma,
    ];

    // 1. First create an active sticky/lease binding without country (`session_id = "sess_shared"`).
    let unscoped = service
        .select_proxy(&ProxySelectionQuery {
            session_id: Some("sess_shared".to_string()),
            client_ip: Some("203.0.113.10".to_string()),
            lease_affinity: true,
            ..Default::default()
        })
        .expect("unscoped request without country must allow regional proxy");
    assert!(unscoped.id == na_id || unscoped.id == eu_id);

    // 2. Now request a fixed country across EVERY strategy (even with same session_id, client_ip,
    //    lease_affinity=true, or explicit preferred_id): MUST return None!
    for strat in all_strategies {
        service.set_strategy(strat).expect("set strategy");
        for cc in ["US", "CA", "DE", "FR", "VN"] {
            let picked = service.select_proxy(&ProxySelectionQuery {
                country: Some(cc.to_string()),
                session_id: Some("sess_shared".to_string()),
                client_ip: Some("203.0.113.10".to_string()),
                lease_affinity: true,
                strategy: Some(strat),
                ..Default::default()
            });
            assert!(
                picked.is_none(),
                "Region-only proxies must NEVER serve country={cc} under strategy {strat:?}, got {picked:?}"
            );
        }

        let preferred_bypass = service.select_proxy(&ProxySelectionQuery {
            country: Some("US".to_string()),
            preferred_id: Some(na_id.clone()),
            strategy: Some(strat),
            ..Default::default()
        });
        assert!(
            preferred_bypass.is_none(),
            "preferred_id must not bypass country exclusion on region-only proxy"
        );
    }

    // 3. Requests WITHOUT country (omitted, empty, "auto", "*") ARE eligible and round-robin across na1 & eu1!
    service
        .set_strategy(ProxyRotationStrategy::RoundRobin)
        .expect("set rr");
    let p1 = service
        .select_proxy(&ProxySelectionQuery::default())
        .expect("global 1");
    let p2 = service
        .select_proxy(&ProxySelectionQuery {
            country: Some("".to_string()),
            ..Default::default()
        })
        .expect("global empty cc");
    let p3 = service
        .select_proxy(&ProxySelectionQuery {
            country: Some("auto".to_string()),
            ..Default::default()
        })
        .expect("global auto cc");
    assert_ne!(p1.id, p2.id, "Global requests should rotate na1 <-> eu1");
    assert_eq!(p1.id, p3.id);

    // 4. Region-filtered requests (no country!) route strictly to matching macro-region!
    for _ in 0..4 {
        let only_na = service
            .select_proxy(&ProxySelectionQuery {
                region: Some("na1".to_string()),
                ..Default::default()
            })
            .expect("region na1");
        assert_eq!(only_na.id, na_id);

        let only_eu = service
            .select_proxy(&ProxySelectionQuery {
                region: Some("EU".to_string()),
                ..Default::default()
            })
            .expect("region EU");
        assert_eq!(only_eu.id, eu_id);
    }

    let missing_region = service.select_proxy(&ProxySelectionQuery {
        region: Some("AS".to_string()),
        ..Default::default()
    });
    assert!(missing_region.is_none());

    // 5. Add a fixed-country US proxy alongside na1 & eu1:
    //    - country=US picks ONLY the fixed US proxy.
    //    - country=None & region=NA rotates across BOTH na1 and the fixed US proxy (since US is in NA).
    let fixed_us = UpstreamProxy::parse(
        "https://u_ss:p_ss@us-nyc.prod.surfshark.com:443",
        Some("Surfshark US"),
        Some("US"),
        None,
    )
    .expect("fixed us");
    let us_id = service.add_proxy(fixed_us).expect("add us");

    for _ in 0..5 {
        let picked_us = service
            .select_proxy(&ProxySelectionQuery {
                country: Some("US".to_string()),
                round_robin: true,
                ..Default::default()
            })
            .expect("pick fixed US");
        assert_eq!(
            picked_us.id, us_id,
            "country=US must select only fixed US proxy, never na1/eu1"
        );
    }

    let mut na_region_picks = Vec::new();
    for _ in 0..4 {
        let picked_na = service
            .select_proxy(&ProxySelectionQuery {
                region: Some("NA".to_string()),
                round_robin: true,
                ..Default::default()
            })
            .expect("pick region NA");
        assert_ne!(picked_na.id, eu_id);
        na_region_picks.push(picked_na.id);
    }
    assert!(na_region_picks.contains(&na_id));
    assert!(na_region_picks.contains(&us_id));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_rest_mcp_module_proxy_headers_and_dashboard_for_regional_proxies() {
    let (dir, service) = make_temp_service("rest_mcp_ui", ProxyRotationStrategy::RoundRobin);

    // 1. GeoIP JSON body extraction (`https://proxy.enzonic.com/api/app/v1/ip` format)
    let (cc_us, reg_na) = extract_exit_country_and_region_from_body(
        r#"{"ip":"132.226.92.23","country":"US","city":"Phoenix"}"#,
    );
    assert_eq!(cc_us.as_deref(), Some("US"));
    assert_eq!(reg_na.as_deref(), Some("NA"));

    let (cc_de, reg_eu) = extract_exit_country_and_region_from_body(
        r#"{"ip":"51.254.243.107","country":"DE","city":"Frankfurt"}"#,
    );
    assert_eq!(cc_de.as_deref(), Some("DE"));
    assert_eq!(reg_eu.as_deref(), Some("EU"));

    // 2. Bulk add both user curl lines via POST /proxies/add
    let add_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/add",
            "body": {
                "round_robin": true,
                "proxies": [
                    r#"curl -s --max-time 10 --proxy-insecure -x "https://u658:xxxx-c@na1.px.enzonic.com:21403" https://ifconfig.me <= na1"#,
                    r#"curl -v --max-time 10 --proxy-insecure -x "https://u658:xxxx-c@eu1.px.enzonic.com:21403" https://proxy.enzonic.com/api/app/v1/ip <= eu1"#
                ]
            }
        }),
        &service,
    );
    assert_eq!(add_resp["status"], 200);
    let add_body: Value =
        serde_json::from_str(add_resp["body"].as_str().unwrap_or("{}")).expect("add json");
    assert_eq!(add_body["added_count"], 2);

    // 3. POST /proxies/next with country="US" MUST return 404
    let next_us = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/next",
            "body": { "country": "US" }
        }),
        &service,
    );
    assert_eq!(next_us["status"], 404);

    // 4. POST /proxies/next without country + region="EU" & session_id="job1" returns 200 (eu1)
    let next_eu = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/next",
            "body": { "region": "EU", "session_id": "job1", "mode": "intercept" }
        }),
        &service,
    );
    assert_eq!(next_eu["status"], 200);
    let next_eu_body: Value =
        serde_json::from_str(next_eu["body"].as_str().unwrap_or("{}")).expect("next eu json");
    assert_eq!(next_eu_body["proxy"]["host"], "eu1.px.enzonic.com");
    assert_eq!(next_eu_body["proxy"]["region"], "EU");
    assert_eq!(next_eu_body["proxy"]["region_only"], true);
    assert!(next_eu_body["proxy"]["country"].is_null());
    assert_eq!(
        next_eu_body["proxy"]["auth"]["username"], "u658",
        "Upstream credentials must remain untouched"
    );
    assert_eq!(next_eu_body["module_proxy"]["account"], "~region-EU~job1");

    // 5. GET /module-proxy?region=na1&round_robin=true generates region account syntax
    let mp_resp = handle_request(
        json!({
            "method": "GET",
            "path": "/module-proxy?region=na1&round_robin=true"
        }),
        &service,
    );
    assert_eq!(mp_resp["status"], 200);
    let mp_body: Value =
        serde_json::from_str(mp_resp["body"].as_str().unwrap_or("{}")).expect("mp json");
    assert_eq!(mp_body["module_proxy"]["account"], "~region-NA~~rr");

    // 6. Inbound :3128 HTTP headers & SOCKS5 username routing enforce the same invariant
    let q_hdr_eu = extract_proxy_query_from_headers(
        "CONNECT ifconfig.me:443 HTTP/1.1\r\nHost: ifconfig.me:443\r\nX-Proxy-Region: eu1\r\n\r\n",
    );
    let picked_hdr_eu = service.select_proxy(&q_hdr_eu).expect("X-Proxy-Region eu1");
    assert_eq!(picked_hdr_eu.host, "eu1.px.enzonic.com");

    let q_hdr_us = extract_proxy_query_from_headers(
        "CONNECT ifconfig.me:443 HTTP/1.1\r\nHost: ifconfig.me:443\r\nX-Proxy-Country: US\r\nX-Proxy-Region: NA\r\n\r\n",
    );
    assert!(
        service.select_proxy(&q_hdr_us).is_none(),
        "X-Proxy-Country: US must still exclude region-only NA proxy even if X-Proxy-Region is also sent"
    );

    let q_socks_na = extract_proxy_query_from_socks5_username("~region-NA~~rr");
    let picked_socks_na = service
        .select_proxy(&q_socks_na)
        .expect("socks5 ~region-NA~~rr");
    assert_eq!(picked_socks_na.host, "na1.px.enzonic.com");

    let q_socks_us = extract_proxy_query_from_socks5_username("~US~~rr");
    assert!(service.select_proxy(&q_socks_us).is_none());

    // 7. MCP tools/call: add_upstream_proxy (structured region) + get_next_proxy + update_upstream_proxy
    let mcp_add = handle_request(
        json!({
            "method": "POST",
            "path": "/tools/call",
            "body": {
                "name": "proxy-guard__add_upstream_proxy",
                "arguments": {
                    "protocol": "https",
                    "server_address": "198.51.100.88",
                    "port": 21403,
                    "account": "u658",
                    "password": "xxxx-c",
                    "region": "AS",
                    "region_only": true
                }
            }
        }),
        &service,
    );
    assert_eq!(mcp_add["status"], 200);
    let mcp_next_as = handle_request(
        json!({
            "method": "POST",
            "path": "/tools/call",
            "body": {
                "name": "proxy-guard__get_next_proxy",
                "arguments": { "region": "AS" }
            }
        }),
        &service,
    );
    assert_eq!(mcp_next_as["status"], 200);
    let mcp_next_as_text = mcp_next_as["body"].as_str().unwrap_or("");
    assert!(mcp_next_as_text.contains("198.51.100.88"));

    let upd_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/update",
            "body": {
                "id": "198.51.100.88:21403:u658",
                "region": "SA",
                "region_only": true
            }
        }),
        &service,
    );
    assert_eq!(upd_resp["status"], 200);
    let sa_pick = service
        .select_proxy(&ProxySelectionQuery {
            region: Some("SA".to_string()),
            ..Default::default()
        })
        .expect("updated SA region proxy");
    assert_eq!(sa_pick.host, "198.51.100.88");
    assert!(sa_pick.is_region_only());
    assert_eq!(sa_pick.country, None);

    // 8. Dashboard HTML renders regional badges, filters, and Module Proxy region selector
    let html = render_dashboard_html(&service);
    assert!(html.contains(r#"id="proxyRegionCode""#));
    assert!(html.contains(r#"id="mpFilterRegion""#));
    assert!(html.contains(r#"id="editProxyRegion""#));
    assert!(html.contains(r#"id="batchEditProxyRegion""#));
    assert!(html.contains(r#"data-country="REGION:NA""#));
    assert!(html.contains(r#"data-country="REGION:EU""#));
    assert!(html.contains(r#"data-region="NA""#));
    assert!(html.contains(r#"data-region-only="true""#));
    assert!(html.contains("🌐 NA (Region)"));
    assert!(html.contains("🌐 EU (Region)"));

    let _ = std::fs::remove_dir_all(&dir);
}

fn spawn_mock_regional_http_proxy(
    label: &'static str,
) -> (
    u16,
    Arc<AtomicUsize>,
    Arc<AtomicBool>,
    thread::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock regional proxy");
    let port = listener.local_addr().expect("local addr").port();
    let _ = listener.set_nonblocking(true);
    let hits = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let hits_clone = Arc::clone(&hits);
    let stop_clone = Arc::clone(&stop);

    let handle = thread::spawn(move || {
        while !stop_clone.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut req_buf = [0u8; 2048];
                    let n = stream.read(&mut req_buf).unwrap_or(0);
                    let req_text = String::from_utf8_lossy(&req_buf[..n]);
                    hits_clone.fetch_add(1, Ordering::SeqCst);
                    // Verify fixed credentials `u658:xxxx-c` arrived untouched!
                    let expected_b64 = base64_encode(b"u658:xxxx-c");
                    let auth_ok = req_text.contains(&format!("Basic {expected_b64}"));
                    let body = if auth_ok {
                        format!(r#"{{"region_gateway":"{label}","auth_ok":true}}"#)
                    } else {
                        format!(r#"{{"region_gateway":"{label}","auth_ok":false}}"#)
                    };
                    let status_line = if auth_ok {
                        "HTTP/1.1 200 OK"
                    } else {
                        "HTTP/1.1 407 Proxy Authentication Required"
                    };
                    let resp = format!(
                        "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(15));
                }
                Err(_) => break,
            }
        }
    });
    (port, hits, stop, handle)
}

#[test]
fn test_live_module_proxy_tcp_http_and_socks5_enforces_region_only_no_country_rule() {
    let (dir, service) = make_temp_service("live_tcp_mp", ProxyRotationStrategy::RoundRobin);

    let (na_port, na_hits, na_stop, na_join) = spawn_mock_regional_http_proxy("NA1");
    let (eu_port, eu_hits, eu_stop, eu_join) = spawn_mock_regional_http_proxy("EU1");

    // Register both regional proxies pointing to our local mock gateways (`#region:NA`, `#region:EU`)
    let add_resp = handle_request(
        json!({
            "method": "POST",
            "path": "/proxies/add",
            "body": {
                "round_robin": true,
                "proxies": [
                    format!("http://u658:xxxx-c@127.0.0.1:{na_port}#region:NA"),
                    format!("http://u658:xxxx-c@127.0.0.1:{eu_port}#region:EU")
                ]
            }
        }),
        &service,
    );
    assert_eq!(add_resp["status"], 200);

    let server = ProxyServer::new(0, None, Arc::clone(&service));
    let shutdown = server.shutdown_handle();
    let (srv_handle, mp_port) = server.start_background().expect("start Module Proxy");

    // 1. Request WITH fixed country (`US:x`) via Module Proxy HTTP MUST FAIL CLOSED (502) and make ZERO upstream hits!
    {
        let mut client = TcpStream::connect(("127.0.0.1", mp_port)).expect("connect mp");
        let _ = client.set_read_timeout(Some(Duration::from_secs(3)));
        let auth = base64_encode(b"US:x");
        let req = format!(
            "GET http://93.184.216.34/ip HTTP/1.1\r\nHost: 93.184.216.34\r\nProxy-Authorization: Basic {auth}\r\nConnection: close\r\n\r\n"
        );
        client.write_all(req.as_bytes()).expect("write US req");
        let mut out = String::new();
        let _ = client.read_to_string(&mut out);
        assert!(
            out.starts_with("HTTP/1.1 502"),
            "Country=US request must fail closed when only regional proxies exist, got: {out}"
        );
        assert_eq!(na_hits.load(Ordering::SeqCst), 0);
        assert_eq!(eu_hits.load(Ordering::SeqCst), 0);
    }

    // 2. Request WITHOUT country (`auto:x`) via Module Proxy HTTP SUCCEEDS with untouched `u658:xxxx-c`!
    {
        let mut client = TcpStream::connect(("127.0.0.1", mp_port)).expect("connect mp auto");
        let _ = client.set_read_timeout(Some(Duration::from_secs(3)));
        let auth = base64_encode(b"auto:x");
        let req = format!(
            "GET http://93.184.216.34/check1 HTTP/1.1\r\nHost: 93.184.216.34\r\nProxy-Authorization: Basic {auth}\r\nConnection: close\r\n\r\n"
        );
        client.write_all(req.as_bytes()).expect("write auto req");
        let mut out = String::new();
        let _ = client.read_to_string(&mut out);
        assert!(
            out.starts_with("HTTP/1.1 200"),
            "Expected 200 OK, got: {out}"
        );
        assert!(
            out.contains(r#""auth_ok":true"#),
            "Expected auth_ok:true, got: {out}"
        );
    }

    // 3. Request WITH region filter (`~region-EU~~rr:x`, NO country) routes strictly to EU1!
    let eu_before = eu_hits.load(Ordering::SeqCst);
    let na_before = na_hits.load(Ordering::SeqCst);
    {
        let mut client = TcpStream::connect(("127.0.0.1", mp_port)).expect("connect mp eu");
        let _ = client.set_read_timeout(Some(Duration::from_secs(3)));
        let auth = base64_encode(b"~region-EU~~rr:x");
        let req = format!(
            "GET http://93.184.216.34/check_eu HTTP/1.1\r\nHost: 93.184.216.34\r\nProxy-Authorization: Basic {auth}\r\nConnection: close\r\n\r\n"
        );
        client.write_all(req.as_bytes()).expect("write eu req");
        let mut out = String::new();
        let _ = client.read_to_string(&mut out);
        assert!(
            out.starts_with("HTTP/1.1 200"),
            "Expected 200 OK on EU, got: {out}"
        );
        assert!(
            out.contains(r#""region_gateway":"EU1""#),
            "Expected EU1, got: {out}"
        );
        assert_eq!(eu_hits.load(Ordering::SeqCst), eu_before + 1);
        assert_eq!(na_hits.load(Ordering::SeqCst), na_before);
    }

    // 4. SOCKS5 RFC 1928/1929 with username `US` MUST fail closed (non-zero SOCKS5 reply) with ZERO hits!
    let eu_before_s5 = eu_hits.load(Ordering::SeqCst);
    let na_before_s5 = na_hits.load(Ordering::SeqCst);
    {
        let mut s5 = TcpStream::connect(("127.0.0.1", mp_port)).expect("connect socks5 US");
        let _ = s5.set_read_timeout(Some(Duration::from_secs(3)));
        // Greeting: VER=5, NMETHODS=1, METHOD=0x02 (Username/Password)
        s5.write_all(&[0x05, 0x01, 0x02]).expect("s5 greeting");
        let mut greet_resp = [0u8; 2];
        s5.read_exact(&mut greet_resp).expect("s5 greet resp");
        assert_eq!(greet_resp, [0x05, 0x02]);
        // RFC 1929 auth: VER=1, ULEN=2, "US", PLEN=1, "x"
        s5.write_all(&[0x01, 0x02, b'U', b'S', 0x01, b'x'])
            .expect("s5 auth");
        let mut auth_resp = [0u8; 2];
        s5.read_exact(&mut auth_resp).expect("s5 auth resp");
        assert_eq!(auth_resp, [0x01, 0x00]);
        // CONNECT 93.184.216.34:80
        s5.write_all(&[0x05, 0x01, 0x00, 0x01, 93, 184, 216, 34, 0, 80])
            .expect("s5 connect");
        let mut conn_resp = [0u8; 10];
        s5.read_exact(&mut conn_resp).expect("s5 conn resp");
        assert_ne!(
            conn_resp[1], 0x00,
            "SOCKS5 username 'US' must reject connection when only regional proxies exist"
        );
        assert_eq!(eu_hits.load(Ordering::SeqCst), eu_before_s5);
        assert_eq!(na_hits.load(Ordering::SeqCst), na_before_s5);
    }

    shutdown.store(true, Ordering::Relaxed);
    na_stop.store(true, Ordering::Relaxed);
    eu_stop.store(true, Ordering::Relaxed);
    let _ = srv_handle.join();
    let _ = na_join.join();
    let _ = eu_join.join();
    let _ = std::fs::remove_dir_all(&dir);
}
