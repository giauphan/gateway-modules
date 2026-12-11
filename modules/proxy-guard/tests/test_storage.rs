//! Tests for FileStorageAdapter persistence, whitelist, rules, metrics, and proxy state.

use proxy_guard::domain::{
    FlowMetrics, PatternType, ProxyProtocol, Rule, RuleAction, RuleCategory, UpstreamProxy,
};
use proxy_guard::ports::{MetricsStoragePort, ProxyPoolStoragePort, RuleRepositoryPort};
use proxy_guard::storage::FileStorageAdapter;
use std::fs;
use std::path::PathBuf;

struct TempStorageDir {
    path: PathBuf,
}

impl TempStorageDir {
    fn new(suffix: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "pg_storage_test_{}_{}_{}",
            suffix,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = fs::create_dir_all(&path);
        Self { path }
    }
}

impl Drop for TempStorageDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[test]
fn test_storage_rules_and_whitelist() {
    let temp = TempStorageDir::new("rules");
    let storage = FileStorageAdapter::new(&temp.path);

    // Initial builtin rules loaded
    let rules = storage.load_rules();
    assert!(!rules.is_empty(), "Builtin rules must be loaded");

    // Add a custom rule and save
    let mut modified_rules = rules.clone();
    let custom = Rule::new(
        "custom-1",
        "Custom Block",
        RuleCategory::Custom,
        PatternType::DomainSuffix,
        "custom-tracker.com",
        RuleAction::Block403,
        100,
        "Custom rule description",
    );
    modified_rules.push(custom);
    assert!(storage.save_rules(&modified_rules).is_ok());

    let updated_rules = storage.load_rules();
    assert!(updated_rules.iter().any(|r| r.id == "custom-1"));

    // Remove custom rule and save
    modified_rules.retain(|r| r.id != "custom-1");
    assert!(storage.save_rules(&modified_rules).is_ok());
    let after_remove = storage.load_rules();
    assert!(!after_remove.iter().any(|r| r.id == "custom-1"));

    // Whitelist management
    let initial_wl = storage.load_whitelist();
    assert!(!initial_wl.contains(&"www.google-analytics.com".to_string()));

    let updated_wl = vec!["www.google-analytics.com".to_string()];
    assert!(storage.save_whitelist(&updated_wl).is_ok());
    assert_eq!(storage.load_whitelist(), updated_wl);

    // Reload from disk to verify persistence roundtrip
    let reloaded = FileStorageAdapter::new(&temp.path);
    assert_eq!(reloaded.load_whitelist(), updated_wl);

    // Remove from whitelist
    assert!(storage.save_whitelist(&[]).is_ok());
    assert!(storage.load_whitelist().is_empty());
}

#[test]
fn test_storage_metrics_persistence() {
    let temp = TempStorageDir::new("metrics");
    let storage = FileStorageAdapter::new(&temp.path);

    let m1 = FlowMetrics {
        total_requests: 100,
        blocked_requests: 70,
        forwarded_requests: 30,
        direct_bypassed_requests: 0,
        bytes_saved: 5_000_000,
        upstream_bytes_used: 100_000,
        cost_per_gb_usd: 3.5,
        estimated_cost_saved_usd: 0.0175,
        ..Default::default()
    };

    assert!(storage.save_metrics(&m1).is_ok());
    let loaded = storage.load_metrics();
    assert_eq!(loaded.total_requests, 100);
    assert_eq!(loaded.blocked_requests, 70);
    assert_eq!(loaded.bytes_saved, 5_000_000);

    // Reset metrics by saving default
    assert!(storage.save_metrics(&FlowMetrics::default()).is_ok());
    let reset = storage.load_metrics();
    assert_eq!(reset.total_requests, 0);
    assert_eq!(reset.bytes_saved, 0);
}

#[test]
fn test_storage_proxies_persistence_and_permissions() {
    let temp = TempStorageDir::new("proxies");
    let storage = FileStorageAdapter::new(&temp.path);

    let p1 = UpstreamProxy::parse(
        "http://alice:secret@proxy1.com:8080",
        Some("p1"),
        Some("US"),
        Some(vec!["fast".to_string()]),
    )
    .expect("Valid proxy");

    let p2 = UpstreamProxy::parse("socks5://proxy2.com:1080", Some("p2"), Some("DE"), None)
        .expect("Valid socks5 proxy");

    assert!(storage.save_proxies(&[p1, p2]).is_ok());

    // Verify file permissions on Unix are 0o600
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let proxy_file = temp.path.join(".state").join("proxies.json");
        let metadata = fs::metadata(&proxy_file).expect("File must exist");
        let mode = metadata.permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "State file permissions must be 0600 (owner-only)"
        );
    }

    // Verify reloading reads saved proxies
    let reloaded = FileStorageAdapter::new(&temp.path);
    let loaded_proxies = reloaded.load_proxies();
    assert_eq!(loaded_proxies.len(), 2);
    assert_eq!(loaded_proxies[0].host, "proxy1.com");
    assert_eq!(loaded_proxies[1].protocol, ProxyProtocol::Socks5);
}

#[test]
fn test_storage_corrupted_file_recovery() {
    let temp = TempStorageDir::new("corrupted");
    let state_dir = temp.path.join(".state");
    fs::create_dir_all(&state_dir).expect("Directory created");

    // Write completely corrupted JSON into state files
    fs::write(state_dir.join("rules.json"), b"INVALID JSON {[[{").expect("Corrupted rules written");
    fs::write(state_dir.join("whitelist.json"), b"INVALID JSON")
        .expect("Corrupted whitelist written");
    fs::write(state_dir.join("metrics.json"), b"{ not json }").expect("Corrupted metrics written");
    fs::write(state_dir.join("proxies.json"), b"broken").expect("Corrupted proxies written");

    // Loading corrupted files must not panic and must fall back gracefully
    let storage = FileStorageAdapter::new(&temp.path);
    let rules = storage.load_rules();
    assert!(!rules.is_empty(), "Built-in fallback rules must be loaded");
    let metrics = storage.load_metrics();
    assert_eq!(metrics.total_requests, 0);
    let proxies = storage.load_proxies();
    assert!(proxies.is_empty());
}

#[test]
fn test_v1_19_0_legacy_rules_merge_and_cache_config_persistence() {
    use proxy_guard::domain::{PatternType, Rule, RuleAction, RuleCategory};
    use proxy_guard::http_cache::HttpCacheConfig;
    use proxy_guard::ports::RuleRepositoryPort;
    use std::collections::HashMap;

    let temp = TempStorageDir::new("v1_19_merge");
    let state_dir = temp.path.join(".state");
    fs::create_dir_all(&state_dir).expect("state dir");

    // 1. Seed a legacy rules.json containing only old fonts-gstatic (priority 68) & disabled analytics
    let legacy_rules = vec![
        Rule::new(
            "fonts-gstatic",
            "Google Static Font Files",
            RuleCategory::Font,
            PatternType::DomainSuffix,
            "fonts.gstatic.com",
            RuleAction::Block204,
            68,
            "Legacy priority",
        ),
        Rule {
            enabled: false,
            ..Rule::new(
                "ga-analytics-domain",
                "Google Analytics Domain",
                RuleCategory::Analytics,
                PatternType::DomainSuffix,
                "google-analytics.com",
                RuleAction::MockScript,
                95,
                "Disabled by user",
            )
        },
    ];
    fs::write(
        state_dir.join("rules.json"),
        serde_json::to_string(&legacy_rules).expect("serialize legacy rules"),
    )
    .expect("write legacy rules");

    let storage = FileStorageAdapter::new(&temp.path);
    let merged = storage.load_rules();
    let fg = merged
        .iter()
        .find(|r| r.id == "fonts-gstatic")
        .expect("fonts-gstatic present");
    assert!(
        fg.priority >= 85,
        "Legacy fonts-gstatic priority should upgrade to >= 85"
    );
    assert!(
        merged.iter().any(|r| r.id == "mediavine-ads"),
        "New built-in catalog rule should be merged"
    );
    assert!(
        merged.iter().any(|r| r.id == "split-gstatic"),
        "New gstatic.com Direct bypass rule should be merged"
    );
    let ga_new = merged
        .iter()
        .find(|r| r.id == "ga-gtm-js")
        .expect("new analytics rule merged");
    assert!(
        !ga_new.enabled,
        "Newly merged Analytics rule should inherit user's disabled Analytics state"
    );

    // 2. Verify HTTP cache config persists across FileStorageAdapter reloads
    let mut overrides = HashMap::new();
    overrides.insert("orgsearch.domain.example".to_string(), 3600);
    let cfg = HttpCacheConfig {
        enabled: true,
        max_entries: 2048,
        max_body_bytes: 2_097_152,
        default_ttl_secs: 600,
        domain_ttl_overrides: overrides,
        auth_whitelisted_domains: vec![],
    };
    storage.save_cache_config(&cfg).expect("save cache config");

    let reloaded = FileStorageAdapter::new(&temp.path);
    let loaded_cfg = reloaded.load_cache_config();
    assert!(loaded_cfg.enabled);
    assert_eq!(loaded_cfg.max_entries, 2048);
    assert_eq!(loaded_cfg.max_body_bytes, 2_097_152);
    assert_eq!(
        loaded_cfg
            .domain_ttl_overrides
            .get("orgsearch.domain.example")
            .copied(),
        Some(3600)
    );
}

#[test]
fn test_gateway_sqlite_storage_registers_tables_and_persists_service_data() {
    use proxy_guard::domain::ProxyRotationStrategy;
    use proxy_guard::ports::{FlowOptimizerPort, MetricsPort, ProxyPoolManagementPort};
    use proxy_guard::proxy_pool::ProxyPool;
    use proxy_guard::service::ProxyGuardService;
    use proxy_guard::storage::GatewaySqliteStorage;
    use std::sync::Arc;

    let temp = TempStorageDir::new("sqlite_persist");
    let db_path = temp.path.join("gateway.db");

    {
        let sqlite = Arc::new(
            GatewaySqliteStorage::open(&db_path, &temp.path).expect("open gateway sqlite"),
        );
        let pool = Arc::new(ProxyPool::new(
            Arc::clone(&sqlite) as Arc<_>,
            ProxyRotationStrategy::RoundRobin,
        ));
        let svc = ProxyGuardService::new(
            Arc::clone(&sqlite) as Arc<_>,
            Arc::clone(&sqlite) as Arc<_>,
            pool,
            3.5,
        );

        let proxy = UpstreamProxy::parse(
            "http://user:pass@127.0.0.1:8080",
            Some("local-p"),
            Some("US"),
            None,
        )
        .expect("parse proxy");
        svc.add_proxy(proxy).expect("add proxy");

        let blocked = svc.evaluate_url(
            "https://www.google-analytics.com/analytics.js",
            "GET",
            Some("script"),
        );
        assert!(blocked.is_blocked());
        svc.evaluate_url("https://api.app.example/v1/chat", "POST", Some("xhr"));
        svc.flush_dirty_state().expect("flush dirty state");
    }

    // Read back via a brand new GatewaySqliteStorage + ProxyGuardService instance
    {
        let sqlite2 = Arc::new(
            GatewaySqliteStorage::open(&db_path, &temp.path).expect("reopen gateway sqlite"),
        );
        let pool2 = Arc::new(ProxyPool::new(
            Arc::clone(&sqlite2) as Arc<_>,
            ProxyRotationStrategy::RoundRobin,
        ));
        let svc2 = ProxyGuardService::new(
            Arc::clone(&sqlite2) as Arc<_>,
            Arc::clone(&sqlite2) as Arc<_>,
            pool2,
            3.5,
        );
        svc2.reload_live_state();

        let metrics = svc2.get_metrics();
        assert_eq!(metrics.total_requests, 2);
        assert_eq!(metrics.blocked_requests, 1);
        assert!(metrics.bytes_saved > 0);

        let logs = svc2.get_request_logs(10);
        assert_eq!(logs.len(), 2);
        assert_eq!(svc2.list_proxies().len(), 1);
    }

    // Verify physical tables & module_tables registry inside gateway.db
    let raw_conn = rusqlite::Connection::open(&db_path).expect("raw sqlite open");
    let reg_count: i64 = raw_conn
        .query_row(
            "SELECT COUNT(*) FROM module_tables WHERE module_id = 'proxy-guard'",
            [],
            |r| r.get(0),
        )
        .expect("query module_tables");
    assert_eq!(reg_count, 6);

    let db_total: i64 = raw_conn
        .query_row(
            "SELECT total_requests FROM mod_proxy_guard__metrics WHERE id = 'global'",
            [],
            |r| r.get(0),
        )
        .expect("query mod_proxy_guard__metrics");
    assert_eq!(db_total, 2);
}

#[test]
fn test_gateway_sqlite_storage_migrates_legacy_state_when_tables_empty() {
    use proxy_guard::domain::RequestLogEntry;
    use proxy_guard::storage::GatewaySqliteStorage;

    let temp = TempStorageDir::new("sqlite_legacy_mig");
    let state_dir = temp.path.join(".state");
    fs::create_dir_all(&state_dir).expect("create legacy .state dir");

    let legacy_metrics = FlowMetrics {
        total_requests: 42,
        blocked_requests: 30,
        forwarded_requests: 12,
        bytes_saved: 123_456,
        cost_per_gb_usd: 4.0,
        ..Default::default()
    };
    fs::write(
        state_dir.join("metrics.json"),
        serde_json::to_string(&legacy_metrics).expect("serialize metrics"),
    )
    .expect("write metrics.json");

    let legacy_logs = vec![RequestLogEntry {
        id: "req_42".to_string(),
        timestamp: "10:00:00 UTC".to_string(),
        method: "GET".to_string(),
        url: "https://www.google-analytics.com/collect".to_string(),
        host: "www.google-analytics.com".to_string(),
        action: "Mocked (JS Stub)".to_string(),
        category: "Analytics".to_string(),
        reason: "Legacy log".to_string(),
        bytes_saved: 4096,
        client_ip: Some("203.0.113.5".to_string()),
        upstream_proxy: None,
    }];
    fs::write(
        state_dir.join("request_logs.json"),
        serde_json::to_string(&legacy_logs).expect("serialize logs"),
    )
    .expect("write request_logs.json");

    let db_path = temp.path.join("gateway.db");
    let sqlite = GatewaySqliteStorage::open(&db_path, &temp.path).expect("open gateway sqlite");
    let loaded = sqlite.load_metrics();
    assert_eq!(loaded.total_requests, 42);
    assert_eq!(loaded.blocked_requests, 30);
    assert_eq!(loaded.bytes_saved, 123_456);
    let loaded_logs = sqlite.load_request_logs();
    assert_eq!(loaded_logs.len(), 1);
    assert_eq!(loaded_logs[0].client_ip.as_deref(), Some("203.0.113.5"));
}

#[test]
fn test_gateway_sqlite_storage_epochs_and_incremental_proxy_health() {
    use proxy_guard::domain::DefaultRoute;
    use proxy_guard::http_cache::HttpCacheConfig;
    use proxy_guard::storage::GatewaySqliteStorage;

    let temp = TempStorageDir::new("sqlite_epochs");
    let db_path = temp.path.join("gateway.db");
    let sqlite = GatewaySqliteStorage::open(&db_path, &temp.path).expect("open gateway sqlite");

    let (r0, c0) = sqlite.state_epochs().expect("sqlite epochs");
    sqlite
        .save_default_route(&DefaultRoute::Direct)
        .expect("save route");
    sqlite
        .save_cache_config(&HttpCacheConfig {
            enabled: true,
            ..Default::default()
        })
        .expect("save cache config");
    let (r1, c1) = sqlite.state_epochs().expect("epochs after update");
    assert!(
        r1 > r0,
        "rules_epoch should advance when default_route changes"
    );
    assert!(
        c1 > c0,
        "cache_epoch should advance when cache config changes"
    );

    let mut p1 = UpstreamProxy::parse("http://u1:p1@127.0.0.1:8081", Some("p1"), Some("US"), None)
        .expect("parse p1");
    let p2 = UpstreamProxy::parse("http://u2:p2@127.0.0.1:8082", Some("p2"), Some("JP"), None)
        .expect("parse p2");
    sqlite
        .save_proxies(&[p1.clone(), p2.clone()])
        .expect("save initial proxies");

    p1.success_count = 7;
    p1.failure_count = 2;
    sqlite
        .save_proxy_health(&[p1, p2])
        .expect("incremental proxy health update");

    let reloaded = sqlite.load_proxies();
    assert_eq!(reloaded.len(), 2);
    assert_eq!(reloaded[0].success_count, 7);
    assert_eq!(reloaded[0].failure_count, 2);
    assert_eq!(reloaded[1].success_count, 0);
}

#[test]
fn test_v1_28_2_multi_instance_sqlite_health_and_mutations_never_overwrite_sibling_proxies() {
    use proxy_guard::domain::{ProxyRotationStrategy, UpstreamProxy};
    use proxy_guard::ports::{ProxyPoolManagementPort, ProxyPoolStoragePort};
    use proxy_guard::proxy_pool::ProxyPool;
    use proxy_guard::storage::GatewaySqliteStorage;
    use std::sync::Arc;

    let temp = TempStorageDir::new("sqlite_multi_instance_no_overwrite");
    let db_path = temp.path.join("gateway.db");

    let sqlite_a = Arc::new(GatewaySqliteStorage::open(&db_path, &temp.path).expect("open A"));
    let sqlite_b = Arc::new(GatewaySqliteStorage::open(&db_path, &temp.path).expect("open B"));

    let old_no_auth = UpstreamProxy::parse(
        "https://vn-hcm.prod.surfshark.com:443",
        None,
        Some("VN"),
        None,
    )
    .expect("parse old");
    let keep_proxy = UpstreamProxy::parse(
        "https://user1:pass1@us-buf-v050.prod.surfshark.com:443",
        None,
        Some("US"),
        None,
    )
    .expect("parse keep");
    sqlite_a
        .save_proxies(&[old_no_auth.clone(), keep_proxy.clone()])
        .expect("seed db");

    // Both sibling pools load the initial 2 proxies
    let pool_a = ProxyPool::new(
        Arc::clone(&sqlite_a) as Arc<dyn ProxyPoolStoragePort>,
        ProxyRotationStrategy::RoundRobin,
    );
    let pool_b = ProxyPool::new(
        Arc::clone(&sqlite_b) as Arc<dyn ProxyPoolStoragePort>,
        ProxyRotationStrategy::RoundRobin,
    );

    // Process B removes old `auth: None` proxy and adds a new authenticated Surfshark proxy
    pool_b
        .remove_proxy(&old_no_auth.id)
        .expect("remove old in B");
    let new_with_auth = UpstreamProxy::parse(
        "https://vn-hcm.prod.surfshark.com:443:surfshark_user_01:secret_pass:VN",
        None,
        None,
        None,
    )
    .expect("parse new");
    pool_b
        .add_proxy(new_with_auth.clone())
        .expect("add new in B");

    // Process A (still holding stale in-memory state!) records a failure on `keep_proxy`
    pool_a.record_proxy_failure_with_reason(&keep_proxy.id, Some("Simulated timeout"));

    // Verify stale health update from A did NOT delete `new_with_auth` or resurrect `old_no_auth`
    let after_health = sqlite_b.load_proxies();
    assert_eq!(after_health.len(), 2);
    assert!(
        after_health.iter().all(|p| p.id != old_no_auth.id),
        "Deleted auth:None proxy must never be resurrected by stale health report"
    );
    let saved_new = after_health
        .iter()
        .find(|p| p.id == new_with_auth.id)
        .expect("new authenticated proxy must remain in DB");
    assert_eq!(
        saved_new.auth.as_ref().map(|a| a.username.as_str()),
        Some("surfshark_user_01")
    );
    let saved_keep = after_health
        .iter()
        .find(|p| p.id == keep_proxy.id)
        .expect("keep_proxy in DB");
    assert_eq!(saved_keep.failure_count, 1);
    assert_eq!(saved_keep.last_error.as_deref(), Some("Simulated timeout"));

    // Process A now adds a 3rd proxy -> must reload live DB first and preserve `new_with_auth`
    let third = UpstreamProxy::parse(
        "https://user3:pass3@ca-tor.prod.surfshark.com:443",
        None,
        Some("CA"),
        None,
    )
    .expect("parse third");
    pool_a.add_proxy(third.clone()).expect("add third in A");

    let final_list = sqlite_b.load_proxies();
    assert_eq!(final_list.len(), 3);
    assert!(final_list.iter().any(|p| p.id == new_with_auth.id));
    assert!(final_list.iter().any(|p| p.id == third.id));
    assert!(final_list.iter().all(|p| p.id != old_no_auth.id));
}

#[test]
fn test_v1_26_0_sqlite_auto_migrates_legacy_request_logs_table_adding_client_ip() {
    use proxy_guard::domain::RequestLogEntry;
    use proxy_guard::ports::MetricsStoragePort;
    use proxy_guard::storage::GatewaySqliteStorage;

    let temp = TempStorageDir::new("sqlite_legacy_client_ip_migration");
    let db_path = temp.path.join("gateway.db");

    // Seed a pre-v1.26.0 gateway.db WITHOUT the `client_ip` column on mod_proxy_guard__request_logs
    {
        let conn = rusqlite::Connection::open(&db_path).expect("open raw sqlite");
        conn.execute_batch(
            "CREATE TABLE module_tables (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                module_id TEXT NOT NULL,
                table_name TEXT NOT NULL,
                physical_table TEXT NOT NULL UNIQUE,
                columns_json TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT (datetime('now')),
                UNIQUE(module_id, table_name)
            );
            CREATE TABLE mod_proxy_guard__metrics (
                id TEXT PRIMARY KEY NOT NULL, total_requests INTEGER NOT NULL,
                blocked_requests INTEGER NOT NULL, saved_bytes INTEGER NOT NULL,
                upstream_bytes INTEGER NOT NULL, metrics_json TEXT NOT NULL, updated_at INTEGER NOT NULL
            );
            CREATE TABLE mod_proxy_guard__request_logs (
                id TEXT PRIMARY KEY NOT NULL, timestamp TEXT NOT NULL, method TEXT NOT NULL,
                url TEXT NOT NULL, host TEXT NOT NULL, action TEXT NOT NULL,
                category TEXT NOT NULL, reason TEXT NOT NULL, bytes_saved INTEGER NOT NULL,
                upstream_proxy TEXT
            );
            CREATE TABLE mod_proxy_guard__proxies (
                id TEXT PRIMARY KEY NOT NULL, name TEXT NOT NULL, host TEXT NOT NULL,
                port INTEGER NOT NULL, country TEXT, weight INTEGER NOT NULL, enabled INTEGER NOT NULL,
                failure_count INTEGER NOT NULL, success_count INTEGER NOT NULL,
                proxy_json TEXT NOT NULL, updated_at INTEGER NOT NULL
            );
            CREATE TABLE mod_proxy_guard__rules (
                id TEXT PRIMARY KEY NOT NULL, pattern TEXT NOT NULL, action TEXT NOT NULL,
                category TEXT NOT NULL, enabled INTEGER NOT NULL, rule_json TEXT NOT NULL, updated_at INTEGER NOT NULL
            );
            CREATE TABLE mod_proxy_guard__settings (
                key TEXT PRIMARY KEY NOT NULL, value_json TEXT NOT NULL, updated_at INTEGER NOT NULL
            );
            INSERT INTO mod_proxy_guard__request_logs
                (id, timestamp, method, url, host, action, category, reason, bytes_saved, upstream_proxy)
            VALUES
                ('req_old:0', '10:00:00 UTC', 'GET', 'http://example.com/', 'example.com', 'Forwarded', 'Other', 'legacy', 0, NULL);",
        )
        .expect("seed legacy tables");
    }

    // Opening GatewaySqliteStorage must auto-add `client_ip` via ALTER TABLE without losing old rows
    let sqlite = GatewaySqliteStorage::open(&db_path, &temp.path).expect("open & migrate");
    let before = sqlite.load_request_logs();
    assert_eq!(before.len(), 1);
    assert_eq!(before[0].client_ip, None);

    // Saving a new log with `client_ip` must succeed and round-trip cleanly
    let mut updated = before;
    updated.push(RequestLogEntry {
        id: "req_new".to_string(),
        timestamp: "10:01:00 UTC".to_string(),
        method: "CONNECT".to_string(),
        url: "https://example.com:443/".to_string(),
        host: "example.com:443".to_string(),
        action: "Forwarded (Upstream)".to_string(),
        category: "Other".to_string(),
        reason: "migrated".to_string(),
        bytes_saved: 0,
        client_ip: Some("198.51.100.99".to_string()),
        upstream_proxy: None,
    });
    sqlite.save_request_logs(&updated).expect("save migrated");
    let after = sqlite.load_request_logs();
    assert_eq!(after.len(), 2);
    assert_eq!(after[1].client_ip.as_deref(), Some("198.51.100.99"));
}

#[test]
fn test_v1_29_0_persistence_validation_rejects_missing_auth_and_invalid_fields() {
    use proxy_guard::domain::{ProxyAuth, ProxyRotationStrategy, UpstreamProxy};
    use proxy_guard::ports::{ProxyPoolManagementPort, ProxyPoolStoragePort};
    use proxy_guard::proxy_pool::ProxyPool;
    use proxy_guard::storage::GatewaySqliteStorage;
    use std::sync::Arc;

    let temp = TempStorageDir::new("sqlite_persistence_validation");
    let db_path = temp.path.join("gateway.db");
    let sqlite = Arc::new(GatewaySqliteStorage::open(&db_path, &temp.path).expect("open sqlite"));
    let pool = ProxyPool::new(
        Arc::clone(&sqlite) as Arc<dyn ProxyPoolStoragePort>,
        ProxyRotationStrategy::RoundRobin,
    );

    // 1. Auth-required Surfshark host without credentials MUST be rejected before saving to DB
    let surfshark_no_auth = UpstreamProxy::parse(
        "https://vn-hcm.prod.surfshark.com:443",
        None,
        Some("VN"),
        None,
    )
    .expect("parse");
    let err = pool
        .add_proxy(surfshark_no_auth)
        .expect_err("must reject surfshark without auth");
    assert!(err.contains("requires authentication"));
    assert!(sqlite.load_proxies().is_empty());

    // 2. Incomplete credentials (empty password) MUST be rejected
    let mut empty_pass = UpstreamProxy::parse(
        "https://user:pass@us-slc.prod.surfshark.com:443",
        None,
        Some("US"),
        None,
    )
    .expect("parse");
    empty_pass.auth = Some(ProxyAuth {
        username: "user".to_string(),
        password: String::new(),
    });
    let err2 = pool
        .add_proxy(empty_pass)
        .expect_err("must reject empty password");
    assert!(err2.contains("missing password"));

    // 3. Invalid country code MUST be rejected
    let mut bad_cc = UpstreamProxy::parse("http://1.2.3.4:8080", None, None, None).expect("parse");
    bad_cc.country = Some("USA123".to_string());
    let err3 = pool
        .add_proxy(bad_cc)
        .expect_err("must reject invalid country");
    assert!(err3.contains("invalid country code"));

    // 4. IP-authorized proxy (Webshare p.webshare.io or explicit `ip_auth` tag) saves without auth
    let webshare_ip_auth =
        UpstreamProxy::parse("http://p.webshare.io:80", None, Some("US"), None).expect("parse");
    pool.add_proxy(webshare_ip_auth)
        .expect("IP-authorized webshare proxy must be allowed without auth");

    // 5. Valid authenticated Surfshark proxy saves cleanly
    let valid = UpstreamProxy::parse(
        "https://vn-hcm.prod.surfshark.com:443:surfshark_user_01:secret_pass:VN",
        None,
        None,
        None,
    )
    .expect("parse valid");
    pool.add_proxy(valid).expect("valid proxy saves cleanly");
    assert_eq!(sqlite.load_proxies().len(), 2);
}

#[test]
fn test_provider_health_persists_and_syncs_across_sqlite_instances() {
    use proxy_guard::domain::ProxyRotationStrategy;
    use proxy_guard::ports::ProxyPoolManagementPort;
    use proxy_guard::proxy_pool::ProxyPool;
    use proxy_guard::storage::GatewaySqliteStorage;
    use std::sync::Arc;

    let temp = TempStorageDir::new("pg_sqlite_provider_health");
    let db_path = temp.path.join("gateway.db");
    let sqlite_a = Arc::new(GatewaySqliteStorage::open(&db_path, &temp.path).expect("open A"));
    let pool_a = Arc::new(ProxyPool::new(
        Arc::clone(&sqlite_a) as Arc<_>,
        ProxyRotationStrategy::DynamicClean,
    ));

    let p1 = UpstreamProxy::parse(
        "http://u1:p1@198.51.100.1:8080",
        Some("P1"),
        Some("US"),
        None,
    )
    .expect("p1");
    let p2 = UpstreamProxy::parse(
        "http://u2:p2@198.51.100.2:8080",
        Some("P2"),
        Some("US"),
        None,
    )
    .expect("p2");
    let id1 = pool_a.add_proxy(p1).expect("add p1");
    let id2 = pool_a.add_proxy(p2).expect("add p2");

    // Instance A records a 429 provider cooldown for "muse" on p1
    pool_a.record_provider_rate_limit_cooldown(&id1, "muse");

    // Instance B opens the same gateway.db (simulating a separate :3128 daemon or restart)
    let sqlite_b = Arc::new(GatewaySqliteStorage::open(&db_path, &temp.path).expect("open B"));
    let pool_b = Arc::new(ProxyPool::new(
        Arc::clone(&sqlite_b) as Arc<_>,
        ProxyRotationStrategy::DynamicClean,
    ));

    // Instance B must skip p1 for "muse" and select p2
    let sel_muse = pool_b
        .select_proxy(&proxy_guard::domain::ProxySelectionQuery {
            country: Some("US".to_string()),
            provider: Some("muse".to_string()),
            dynamic_clean: true,
            ..Default::default()
        })
        .expect("select muse");
    assert_eq!(
        sel_muse.id, id2,
        "p1 must be cooled down for muse in instance B"
    );

    // Meanwhile "domain" in Instance B can still use p1 or p2
    let sel_domain = pool_b
        .select_proxy(&proxy_guard::domain::ProxySelectionQuery {
            country: Some("US".to_string()),
            provider: Some("domain".to_string()),
            preferred_id: Some(id1.clone()),
            dynamic_clean: true,
            ..Default::default()
        })
        .expect("select domain");
    assert_eq!(sel_domain.id, id1, "p1 must remain healthy for domain");

    // Restoring unhealthy proxies must clear SQLite provider_health cooldowns (no zombie cooldown)
    pool_a.restore_unhealthy_proxies().expect("restore");
    pool_b.reload_from_storage();
    let sel_muse_after_restore = pool_b
        .select_proxy(&proxy_guard::domain::ProxySelectionQuery {
            country: Some("US".to_string()),
            provider: Some("muse".to_string()),
            preferred_id: Some(id1.clone()),
            dynamic_clean: true,
            ..Default::default()
        })
        .expect("select muse after restore");
    assert_eq!(
        sel_muse_after_restore.id, id1,
        "p1 must stay restored for muse after reload_from_storage"
    );
}

#[test]
fn test_resi_allowed_providers_persists_in_file_and_sqlite_with_legacy_migration() {
    use proxy_guard::domain::ProxyRotationStrategy;
    use proxy_guard::ports::{ProxyPoolManagementPort, ProxyPoolStoragePort};
    use proxy_guard::proxy_pool::ProxyPool;
    use proxy_guard::storage::GatewaySqliteStorage;
    use std::sync::Arc;

    // 1. FileStorageAdapter round-trip + normalization
    let temp_file = TempStorageDir::new("pg_file_resi_providers");
    {
        let storage = FileStorageAdapter::new(&temp_file.path);
        let pool = ProxyPool::new(
            Arc::new(FileStorageAdapter::new(&temp_file.path)),
            ProxyRotationStrategy::RoundRobin,
        );
        pool.set_resi_allowed_providers(vec![
            " Meta ".to_string(),
            "DOMAIN".to_string(),
            "meta".to_string(),
            "".to_string(),
        ])
        .expect("save resi providers");
        assert_eq!(
            storage.load_resi_allowed_providers(),
            vec!["meta".to_string(), "domain".to_string()]
        );
    }
    let reloaded_pool = ProxyPool::new(
        Arc::new(FileStorageAdapter::new(&temp_file.path)),
        ProxyRotationStrategy::RoundRobin,
    );
    assert_eq!(
        reloaded_pool.get_resi_allowed_providers(),
        vec!["meta".to_string(), "domain".to_string()]
    );

    // 2. GatewaySqliteStorage migrates legacy .state/resi_allowed_providers.json and syncs across instances
    let temp_sqlite = TempStorageDir::new("pg_sqlite_resi_providers");
    let state_dir = temp_sqlite.path.join(".state");
    fs::create_dir_all(&state_dir).expect("mkdir .state");
    fs::write(
        state_dir.join("resi_allowed_providers.json"),
        r#"["Meta","Muse"]"#,
    )
    .expect("write legacy resi_allowed_providers.json");

    let db_path = temp_sqlite.path.join("gateway.db");
    let sqlite_a =
        Arc::new(GatewaySqliteStorage::open(&db_path, &temp_sqlite.path).expect("open A"));
    let pool_a = ProxyPool::new(
        Arc::clone(&sqlite_a) as Arc<_>,
        ProxyRotationStrategy::RoundRobin,
    );
    assert_eq!(
        pool_a.get_resi_allowed_providers(),
        vec!["meta".to_string(), "muse".to_string()]
    );

    let sqlite_b =
        Arc::new(GatewaySqliteStorage::open(&db_path, &temp_sqlite.path).expect("open B"));
    let pool_b = ProxyPool::new(
        Arc::clone(&sqlite_b) as Arc<_>,
        ProxyRotationStrategy::RoundRobin,
    );
    pool_a
        .set_resi_allowed_providers(vec!["domain".to_string()])
        .expect("update in A");
    pool_b.reload_from_storage();
    assert_eq!(
        pool_b.get_resi_allowed_providers(),
        vec!["domain".to_string()]
    );
}
