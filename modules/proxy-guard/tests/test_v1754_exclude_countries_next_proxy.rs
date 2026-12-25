//! Integration & regression tests for `v1.75.4`:
//! Domain-native `exclude_countries: Vec<String>` pre-selection filtering across
//! `POST /proxies/next`, `GET /proxies/next`, MCP `proxy-guard__get_next_proxy`,
//! `preferred_countries` narrowing, fail-closed single-pool bounds, and `:3128` auth routing.

use proxy_guard::domain::{ProxyRotationStrategy, ProxySelectionQuery, UpstreamProxy};
use proxy_guard::handlers::handle_request;
use proxy_guard::mcp::handle_mcp_tool_request;
use proxy_guard::ports::ProxyPoolManagementPort;
use proxy_guard::proxy_pool::ProxyPool;
use proxy_guard::proxy_server::auth_routing::{
    extract_proxy_query_from_headers, extract_proxy_query_from_socks5_username,
};
use proxy_guard::service::ProxyGuardService;
use proxy_guard::storage::FileStorageAdapter;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};

static NEXT_TMP_ID: AtomicU64 = AtomicU64::new(1);

fn make_isolated_service() -> (ProxyGuardService, std::path::PathBuf) {
    let seq = NEXT_TMP_ID.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("pg_v1754_excl_cc_{nanos}_{seq}"));
    let storage = Arc::new(FileStorageAdapter::new(&dir));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&storage) as Arc<_>,
        ProxyRotationStrategy::RoundRobin,
    ));
    let svc = ProxyGuardService::new(
        Arc::clone(&storage) as Arc<_>,
        Arc::clone(&storage) as Arc<_>,
        pool,
        3.5,
    );
    (svc, dir)
}

fn parse_resp_body(resp: &Value) -> Value {
    resp.get("body")
        .and_then(Value::as_str)
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .unwrap_or_else(|| resp["body"].clone())
}

#[test]
fn test_phase1_static_ip_48_vn_nodes_skipped_before_round_robin_in_single_call() {
    let (svc, tmp) = make_isolated_service();

    for i in 1..=48_u16 {
        let mut vn = UpstreamProxy::parse(
            &format!("http://u{i}:p@198.51.100.{i}:8080"),
            Some(&format!("vn-static-{i}")),
            Some("VN"),
            Some(vec!["static_ip".to_string()]),
        )
        .expect("parse vn static proxy");
        vn.pool_name = Some("static_ip".to_string());
        svc.add_proxy(vn).expect("add vn proxy");
    }

    for (host, cc) in [("203.0.113.10", "US"), ("203.0.113.11", "SG")] {
        let mut px = UpstreamProxy::parse(
            &format!("http://clean:p@{host}:8080"),
            Some(&format!("{cc}-static")),
            Some(cc),
            Some(vec!["static_ip".to_string()]),
        )
        .expect("parse non-vn static proxy");
        px.pool_name = Some("static_ip".to_string());
        svc.add_proxy(px).expect("add non-vn proxy");
    }

    let started = std::time::Instant::now();
    let mut leased_countries = Vec::with_capacity(20);
    for _ in 0..20 {
        let resp = handle_request(
            json!({
                "method": "POST",
                "path": "/custom/proxy-guard/proxies/next",
                "body": {
                    "pool": "static_ip",
                    "strategy": "round_robin",
                    "round_robin": true,
                    "provider": "muse",
                    "exclude_countries": ["VN"]
                }
            }),
            &svc,
        );
        assert_eq!(resp["status"], 200, "resp={resp}");
        let body = parse_resp_body(&resp);
        let cc = body["proxy"]["country"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        assert_ne!(cc, "VN", "must never lease excluded VN node: {body}");
        assert!(matches!(cc.as_str(), "US" | "SG"));
        let mod_user = body["module_proxy"]["username"]
            .as_str()
            .unwrap_or_default();
        assert!(
            mod_user.contains("~excl-VN"),
            "module_proxy username must propagate ~excl-VN for :3128 bridging: {mod_user}"
        );
        leased_countries.push(cc);
    }
    let elapsed = started.elapsed();
    assert!(
        elapsed.as_millis() < 250,
        "20 leases must complete well under 250ms, took {elapsed:?}"
    );
    assert!(leased_countries.iter().any(|c| c == "US"));
    assert!(leased_countries.iter().any(|c| c == "SG"));

    // GET query-string CSV compatibility + backward compatibility when omitted
    let get_excl = handle_request(
        json!({
            "method": "GET",
            "path": "/custom/proxy-guard/proxies/next?pool=static_ip&round_robin=true&exclude_countries=vn,cn"
        }),
        &svc,
    );
    assert_eq!(get_excl["status"], 200);
    let get_body = parse_resp_body(&get_excl);
    assert_ne!(get_body["proxy"]["country"], "VN");

    let mut saw_vn_without_filter = false;
    for _ in 0..50 {
        let resp = handle_request(
            json!({
                "method": "POST",
                "path": "/custom/proxy-guard/proxies/next",
                "body": {
                    "pool": "static_ip",
                    "round_robin": true
                }
            }),
            &svc,
        );
        assert_eq!(resp["status"], 200);
        if parse_resp_body(&resp)["proxy"]["country"] == "VN" {
            saw_vn_without_filter = true;
            break;
        }
    }
    assert!(
        saw_vn_without_filter,
        "omitting exclude_countries must preserve backward-compatible round_robin across VN nodes"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn test_fail_closed_404_when_pool_has_only_excluded_country_even_with_exclude_ids_or_rotatable() {
    let (svc, tmp) = make_isolated_service();

    // Single static VN proxy + rotatable VN residential proxy: neither may leak via single_pool_base!
    let mut vn_static = UpstreamProxy::parse(
        "http://u1:p1@198.51.100.200:8080",
        Some("only-vn-static"),
        Some("VN"),
        Some(vec!["static_ip".to_string()]),
    )
    .expect("parse vn static");
    vn_static.pool_name = Some("static_ip".to_string());
    let vn_static_id = vn_static.id.clone();
    svc.add_proxy(vn_static).expect("add vn static");

    let mut vn_resi = UpstreamProxy::parse(
        "http://customer-demo-cc-vn-sessid-abc123:pass@pr.oxylabs.io:7777",
        Some("vn-resi"),
        Some("VN"),
        Some(vec!["residential".to_string()]),
    )
    .expect("parse vn resi");
    vn_resi.pool_name = Some("residential".to_string());
    svc.add_proxy(vn_resi).expect("add vn resi");

    for payload in [
        json!({
            "pool": "static_ip",
            "round_robin": true,
            "exclude_countries": ["VN"]
        }),
        json!({
            "pool": "static_ip",
            "round_robin": true,
            "exclude_ids": [vn_static_id],
            "exclude_countries": ["VN"]
        }),
        json!({
            "pool": "residential",
            "round_robin": true,
            "exclude_ids": ["non-existent-id"],
            "exclude_countries": ["Vietnam"]
        }),
        json!({
            "country": "VN",
            "exclude_countries": ["VN"]
        }),
    ] {
        let resp = handle_request(
            json!({
                "method": "POST",
                "path": "/custom/proxy-guard/proxies/next",
                "body": payload
            }),
            &svc,
        );
        assert_eq!(
            resp["status"], 404,
            "must fail closed with 404 instead of leaking VN proxy: payload={payload} resp={resp}"
        );
    }

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn test_hostname_and_auth_country_inference_without_aura_prefix_false_positives() {
    let (svc, tmp) = make_isolated_service();

    // 1. Surfshark VN host with country explicitly cleared to None
    let mut surf_vn = UpstreamProxy::parse(
        "socks5://u:p@vn-hcm.prod.surfshark.com:1080",
        Some("surf-vn"),
        None,
        Some(vec!["static_ip".to_string()]),
    )
    .expect("parse surfshark vn");
    surf_vn.country = None;
    surf_vn.pool_name = Some("static_ip".to_string());
    svc.add_proxy(surf_vn).expect("add surfshark vn");

    // 2. Auth-encoded `-cc-vn` static proxy with country cleared to None
    let mut auth_vn = UpstreamProxy::parse(
        "http://staticuser-cc-vn:pass@198.51.100.77:8080",
        Some("auth-vn"),
        None,
        Some(vec!["static_ip".to_string()]),
    )
    .expect("parse auth vn");
    auth_vn.country = None;
    auth_vn.pool_name = Some("static_ip".to_string());
    svc.add_proxy(auth_vn).expect("add auth vn");

    // 3. Production Aura US hostname starting with `mh-tv-us-mia-...` (must NOT false-match `MH`)
    let mut aura_us = UpstreamProxy::parse(
        "https://u:p@mh-tv-us-mia-pr-p-2.prod.aura-servers.com:443",
        Some("aura-us"),
        Some("US"),
        Some(vec!["static_ip".to_string()]),
    )
    .expect("parse aura us");
    aura_us.pool_name = Some("static_ip".to_string());
    svc.add_proxy(aura_us).expect("add aura us");

    let q_excl_vn_and_mh = ProxySelectionQuery {
        pool: Some("static_ip".to_string()),
        round_robin: true,
        exclude_countries: vec!["VN".to_string(), "MH".to_string()],
        ..Default::default()
    };
    for _ in 0..5 {
        let picked = svc
            .select_proxy(&q_excl_vn_and_mh)
            .expect("aura US node must remain eligible when VN and MH are excluded");
        assert_eq!(picked.host, "mh-tv-us-mia-pr-p-2.prod.aura-servers.com");
        assert_eq!(picked.country.as_deref(), Some("US"));
    }

    // Conflicting multi-country `country: "VN,US"` + `exclude_countries: ["VN"]` -> selects US
    let q_multi = ProxySelectionQuery {
        pool: Some("static_ip".to_string()),
        country: Some("VN,US".to_string()),
        exclude_countries: vec!["VN".to_string()],
        ..Default::default()
    };
    let picked_multi = svc.select_proxy(&q_multi).expect("must pick US");
    assert_eq!(picked_multi.country.as_deref(), Some("US"));

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn test_preferred_countries_mcp_and_3128_auth_routing_honor_exclude_countries() {
    let (svc, tmp) = make_isolated_service();

    let mut vn_px = UpstreamProxy::parse(
        "http://u1:p@198.51.100.51:8080",
        Some("vn-node"),
        Some("VN"),
        Some(vec!["static_ip".to_string()]),
    )
    .expect("vn");
    vn_px.pool_name = Some("static_ip".to_string());
    svc.add_proxy(vn_px).expect("add vn");

    let mut de_px = UpstreamProxy::parse(
        "http://u2:p@203.0.113.52:8080",
        Some("de-node"),
        Some("DE"),
        Some(vec!["static_ip".to_string()]),
    )
    .expect("de");
    de_px.pool_name = Some("static_ip".to_string());
    svc.add_proxy(de_px).expect("add de");

    let mut pref_prov = BTreeMap::new();
    pref_prov.insert("muse".to_string(), "VN,DE".to_string());
    svc.set_provider_preferred_countries(pref_prov)
        .expect("set provider_preferred_countries");

    // MCP tool `proxy-guard__get_next_proxy` strips VN from provider_preferred_countries and picks DE
    let mcp_res = handle_mcp_tool_request(
        "proxy-guard__get_next_proxy",
        &json!({
            "pool": "static_ip",
            "provider": "muse",
            "round_robin": true,
            "exclude_countries": ["VN"]
        }),
        &svc,
    );
    assert_ne!(
        mcp_res.get("isError").and_then(Value::as_bool),
        Some(true),
        "mcp_res={mcp_res}"
    );
    let mcp_text = mcp_res["content"][0]["text"].as_str().expect("mcp text");
    let mcp_json: Value = serde_json::from_str(mcp_text).expect("parse mcp json");
    assert_eq!(mcp_json["proxy"]["country"], "DE");

    // `:3128` SOCKS5 & HTTP Proxy-Authorization tilde modifier `~excl-VN` + header `X-Proxy-Exclude-Countries`
    let socks_q = extract_proxy_query_from_socks5_username("static_ip~~~muse~rr~excl-VN,CN");
    assert_eq!(socks_q.pool.as_deref(), Some("static_ip"));
    assert_eq!(socks_q.provider.as_deref(), Some("muse"));
    assert!(socks_q.round_robin);
    assert_eq!(
        socks_q.normalized_excluded_countries(),
        vec!["VN".to_string(), "CN".to_string()]
    );
    let socks_picked = svc.select_proxy(&socks_q).expect("socks5 select");
    assert_eq!(socks_picked.country.as_deref(), Some("DE"));

    let hdr_q = extract_proxy_query_from_headers(
        "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nX-Proxy-Pool: static_ip\r\nX-Proxy-Exclude-Countries: VN\r\n\r\n",
    );
    assert_eq!(
        hdr_q.normalized_excluded_countries(),
        vec!["VN".to_string()]
    );
    let hdr_picked = svc.select_proxy(&hdr_q).expect("header select");
    assert_eq!(hdr_picked.country.as_deref(), Some("DE"));

    let _ = std::fs::remove_dir_all(&tmp);
}
