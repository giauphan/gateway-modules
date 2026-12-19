//! Regression Tests for Strict Auth-Country Consistency (`proxy-guard v1.74.2`).
//!
//! Ensures that requesting `country=TW` (or any target ISO country) NEVER returns an upstream
//! proxy whose credentials (`username` OR `password`, including Rayobyte `-country-VN` password
//! routing) silently route to a conflicting country (e.g. `VN`), across:
//! 1. Normal pool selection (`filter_candidates` & preferred-country narrowing)
//! 2. `preferred_id` direct resolution (`resolve_preferred_proxy`)
//! 3. Active lease affinity reuse (`try_resolve_active_lease`)
//! 4. Fallback selection (`select_fallback_candidate` & single-gateway rotatable fallback)
//! 5. Fail-closed rejection of non-adaptable static/bridge proxies with mismatched inline auth

use proxy_guard::domain::{ProxyRotationStrategy, ProxySelectionQuery, UpstreamProxy};
use proxy_guard::ports::{
    MetricsStoragePort, ProxyPoolManagementPort, ProxyPoolStoragePort, RuleRepositoryPort,
};
use proxy_guard::proxy_pool::ProxyPool;
use proxy_guard::service::ProxyGuardService;
use proxy_guard::storage::FileStorageAdapter;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_test_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("pg_v1742_{tag}_{}_{nanos}", std::process::id()));
    let _ = fs::create_dir_all(&dir);
    dir
}

fn make_test_service(base_dir: &Path) -> ProxyGuardService {
    let storage = Arc::new(FileStorageAdapter::new(base_dir));
    let rule_repo: Arc<dyn RuleRepositoryPort> = Arc::clone(&storage) as _;
    let metrics_repo: Arc<dyn MetricsStoragePort> = Arc::clone(&storage) as _;
    let pool_storage: Arc<dyn ProxyPoolStoragePort> = storage;
    let pool = Arc::new(ProxyPool::new(
        pool_storage,
        ProxyRotationStrategy::RoundRobin,
    ));
    let svc = ProxyGuardService::new(rule_repo, metrics_repo, pool, 3.5);
    svc.set_runtime_resi_allowed_providers(vec!["meta".to_string(), "muse".to_string()]);
    svc
}

fn make_rayobyte_mismatched_tw_meta_vn_password() -> UpstreamProxy {
    let mut proxy = UpstreamProxy::parse(
        "http://rayouser:secretpass-country-VN@la.residential.rayobyte.com:8000",
        Some("rayo-mismatched"),
        Some("TW"),
        Some(vec!["residential".to_string()]),
    )
    .expect("parse rayobyte");
    // Simulate stale/mismatched DB metadata where country="TW" while password still carries -country-VN.
    proxy.country = Some("TW".to_string());
    assert!(proxy
        .auth
        .as_ref()
        .expect("auth")
        .password
        .contains("-country-VN"));
    proxy
}

fn make_resi_mismatched_tw_meta_vn_username() -> UpstreamProxy {
    let mut proxy = UpstreamProxy::parse(
        "http://customer-acct-cc-vn:pw123@pr.oxylabs.io:7777",
        Some("oxy-mismatched"),
        Some("TW"),
        Some(vec!["residential".to_string()]),
    )
    .expect("parse oxylabs");
    proxy.country = Some("TW".to_string());
    assert!(proxy
        .auth
        .as_ref()
        .expect("auth")
        .username
        .contains("-cc-vn"));
    proxy
}

#[test]
fn test_v1742_rayobyte_password_country_mismatch_is_rewritten_on_select_preferred_lease_and_fallback(
) {
    let dir = temp_test_dir("rayobyte_pw");
    let service = make_test_service(&dir);

    let primary = make_rayobyte_mismatched_tw_meta_vn_password();
    let primary_id = primary.id.clone();
    service.add_proxy(primary).expect("add rayobyte");

    // 1. Standard selection for country=TW must rewrite password from -country-VN to -country-TW.
    let q_select = ProxySelectionQuery {
        country: Some("TW".to_string()),
        provider: Some("meta".to_string()),
        session_id: Some("worker-tw-1".to_string()),
        lease_affinity: true,
        ..Default::default()
    };
    let selected = service.select_proxy(&q_select).expect("select rayobyte TW");
    let sel_pw = &selected.auth.as_ref().expect("auth").password;
    assert!(
        sel_pw.contains("-country-TW") && !sel_pw.contains("-country-VN"),
        "Expected Rayobyte password rewritten to TW, got: {sel_pw}"
    );
    assert_eq!(selected.country.as_deref(), Some("TW"));

    // 2. Active lease affinity reuse on the next call must also return -country-TW (never -country-VN).
    let reused = service
        .select_proxy(&q_select)
        .expect("reuse active lease TW");
    let reused_pw = &reused.auth.as_ref().expect("auth").password;
    assert!(
        reused_pw.contains("-country-TW") && !reused_pw.contains("-country-VN"),
        "Expected active lease reuse to keep -country-TW, got: {reused_pw}"
    );

    // 3. Direct preferred_id lookup for country=TW must NOT bypass auth check.
    let q_pref = ProxySelectionQuery {
        country: Some("TW".to_string()),
        provider: Some("meta".to_string()),
        preferred_id: Some(primary_id.clone()),
        ..Default::default()
    };
    let pref_sel = service
        .select_proxy(&q_pref)
        .expect("preferred_id rayobyte TW");
    let pref_pw = &pref_sel.auth.as_ref().expect("auth").password;
    assert!(
        pref_pw.contains("-country-TW") && !pref_pw.contains("-country-VN"),
        "Expected preferred_id Rayobyte password rewritten to TW, got: {pref_pw}"
    );

    // 4. Add a second mismatched proxy (Oxylabs username -cc-vn with country=TW metadata) and verify
    //    select_fallback when primary fails rewrites the fallback proxy's username to -cc-tw.
    let backup = make_resi_mismatched_tw_meta_vn_username();
    service.add_proxy(backup).expect("add oxylabs backup");

    let q_fb = ProxySelectionQuery {
        country: Some("TW".to_string()),
        provider: Some("meta".to_string()),
        ..Default::default()
    };
    let fb = service
        .select_fallback(&primary_id, &q_fb)
        .expect("fallback TW");
    let fb_user = &fb.auth.as_ref().expect("auth").username;
    assert!(
        fb_user.contains("-cc-tw") && !fb_user.contains("-cc-vn"),
        "Expected fallback Oxylabs username rewritten to -cc-tw, got: {fb_user}"
    );
    assert_eq!(fb.country.as_deref(), Some("TW"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_v1742_single_rotatable_gateway_fallback_rewrites_mismatched_country() {
    let dir = temp_test_dir("single_rotatable_fb");
    let service = make_test_service(&dir);

    let single = make_rayobyte_mismatched_tw_meta_vn_password();
    let single_id = single.id.clone();
    service.add_proxy(single).expect("add single rayobyte");

    let q_fb = ProxySelectionQuery {
        country: Some("TW".to_string()),
        provider: Some("meta".to_string()),
        ..Default::default()
    };
    let fb = service
        .select_fallback(&single_id, &q_fb)
        .expect("single rotatable gateway fallback TW");
    let fb_pw = &fb.auth.as_ref().expect("auth").password;
    assert!(
        fb_pw.contains("-country-TW") && !fb_pw.contains("-country-VN"),
        "Expected single-gateway fallback to rewrite -country-VN -> -country-TW, got: {fb_pw}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_v1742_non_adaptable_static_proxy_with_conflicting_auth_country_fails_closed() {
    let dir = temp_test_dir("static_fail_closed");
    let service = make_test_service(&dir);

    // Fixed static_ip proxy whose metadata was mistakenly set to TW while inline auth is -cc-vn.
    // Because static_ip proxies cannot dynamically adapt_country, selection MUST fail closed (None)
    // rather than leaking a VN exit IP to a country=TW caller.
    let mut bad_static = UpstreamProxy::parse(
        "http://fixeduser-cc-vn:pw@198.51.100.42:8080",
        Some("bad-static-tw-vn"),
        Some("TW"),
        Some(vec!["static_ip".to_string()]),
    )
    .expect("parse static");
    bad_static.country = Some("TW".to_string());
    let bad_id = bad_static.id.clone();
    service.add_proxy(bad_static).expect("add bad static");

    assert!(
        service
            .select_proxy(&ProxySelectionQuery {
                country: Some("TW".to_string()),
                ..Default::default()
            })
            .is_none(),
        "Static proxy with conflicting -cc-vn auth must not be returned for country=TW"
    );

    assert!(
        service
            .select_proxy(&ProxySelectionQuery {
                country: Some("TW".to_string()),
                preferred_id: Some(bad_id),
                ..Default::default()
            })
            .is_none(),
        "preferred_id lookup must fail closed when static proxy auth conflicts with country=TW"
    );

    // Once a genuine TW static proxy is added, country=TW selects strictly the valid TW proxy.
    let good_static = UpstreamProxy::parse(
        "http://fixeduser-cc-tw:pw@198.51.100.43:8080",
        Some("good-static-tw"),
        Some("TW"),
        Some(vec!["static_ip".to_string()]),
    )
    .expect("parse good static");
    let good_id = good_static.id.clone();
    service.add_proxy(good_static).expect("add good static");

    let sel = service
        .select_proxy(&ProxySelectionQuery {
            country: Some("TW".to_string()),
            ..Default::default()
        })
        .expect("select valid TW static");
    assert_eq!(sel.id, good_id);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_v1742_preferred_country_wildcard_fallback_rewrites_password_country_mismatch() {
    let dir = temp_test_dir("pref_cc_fb");
    let service = make_test_service(&dir);

    let mut pref_map = BTreeMap::new();
    pref_map.insert("meta".to_string(), "TW".to_string());
    service
        .set_provider_preferred_countries(pref_map)
        .expect("set provider preferred countries");

    let primary = make_resi_mismatched_tw_meta_vn_username();
    let primary_id = primary.id.clone();
    let backup = make_rayobyte_mismatched_tw_meta_vn_password();
    service.add_proxy(primary).expect("add primary");
    service.add_proxy(backup).expect("add backup");

    // Wildcard country query with provider="meta" (preferred TW) triggers preferred-country narrowing on fallback.
    let fb = service
        .select_fallback(
            &primary_id,
            &ProxySelectionQuery {
                provider: Some("meta".to_string()),
                ..Default::default()
            },
        )
        .expect("fallback preferred TW");
    let fb_pw = &fb.auth.as_ref().expect("auth").password;
    assert!(
        fb_pw.contains("-country-TW") && !fb_pw.contains("-country-VN"),
        "Expected preferred-country fallback to rewrite Rayobyte password to -country-TW, got: {fb_pw}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_v1742_dual_marker_username_and_password_both_rewritten_to_target_country() {
    let mut dual = UpstreamProxy::parse(
        "http://customer-acct-cc-tw:secret-country-VN@pr.oxylabs.io:7777",
        Some("dual-marker-resi"),
        Some("TW"),
        Some(vec!["residential".to_string()]),
    )
    .expect("parse dual marker");
    dual.country = Some("TW".to_string());

    assert!(dual.has_auth_country_mismatch("TW"));
    let fixed = dual
        .ensure_auth_matches_country("TW")
        .expect("dual marker should rewrite both username and password");
    let auth = fixed.auth.as_ref().expect("auth");
    assert!(
        auth.username.contains("-cc-tw") && !auth.username.contains("-cc-vn"),
        "Unexpected username: {}",
        auth.username
    );
    assert!(
        auth.password.contains("-country-TW") && !auth.password.contains("-country-VN"),
        "Unexpected password: {}",
        auth.password
    );
    assert!(!fixed.has_auth_country_mismatch("TW"));
}
