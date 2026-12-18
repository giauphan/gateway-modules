//! Strict Regression & E2E Tests for `proxy-guard v1.72.2`:
//! 1. SQLite persistence of `recent_dispatch_decisions` (`mod_proxy_guard__dispatch_decisions`) across
//!    `toolcase-gateway` `stdio-stream` worker recycling and concurrent worker reads.
//! 2. In-place auto-migration of existing 6-table `gateway.db` databases to 7 registered `module_tables`
//!    and strict 200-row ring-buffer pruning (`MAX_DISPATCH_DECISIONS`).
//! 3. `FileStorageAdapter` `.state/dispatch_decisions.json` persistence fallback.

use proxy_guard::domain::{ProxyRotationStrategy, UpstreamProxy, MAX_DISPATCH_DECISIONS};
use proxy_guard::handlers::proxy_pool::handle_get_next_proxy;
use proxy_guard::handlers::rules::handle_update_rules;
use proxy_guard::ports::ProxyPoolManagementPort;
use proxy_guard::proxy_pool::ProxyPool;
use proxy_guard::service::ProxyGuardService;
use proxy_guard::storage::{FileStorageAdapter, GatewaySqliteStorage};
use serde_json::json;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "pg_v1722_test_{tag}_{}_{}",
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

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn open_sqlite_service(dir: &TempDir) -> ProxyGuardService {
    let db_path = dir.path.join("gateway.db");
    let sqlite =
        Arc::new(GatewaySqliteStorage::open(&db_path, &dir.path).expect("open gateway.db"));
    let pool = Arc::new(ProxyPool::new(
        Arc::clone(&sqlite) as Arc<_>,
        ProxyRotationStrategy::RoundRobin,
    ));
    ProxyGuardService::new(
        Arc::clone(&sqlite) as Arc<_>,
        Arc::clone(&sqlite) as Arc<_>,
        pool,
        3.5,
    )
}

#[test]
fn test_dispatch_decisions_persist_across_stdio_worker_recycling_and_filter_by_provider() {
    let dir = TempDir::new("sqlite_worker_recycle");

    // Ephemeral stdio-stream Worker #1: registers proxies, configures CA priority, and serves 3 leases
    {
        let svc1 = open_sqlite_service(&dir);
        let ca = UpstreamProxy::parse(
            "https://asffo4al-3uw2r7x:pw@ca-038.totallyacdn.com:443",
            Some("CA-038"),
            Some("CA"),
            Some(vec!["static_ip".to_string()]),
        )
        .expect("parse CA static");
        let us = UpstreamProxy::parse(
            "https://asffo4al-3uw2r7x:pw@us-central-152.totallyacdn.com:443",
            Some("US-152"),
            Some("US"),
            Some(vec!["static_ip".to_string()]),
        )
        .expect("parse US static");
        svc1.add_proxies_batch(vec![ca, us]).expect("add proxies");

        handle_update_rules(
            &json!({
                "client_preferred_countries": { "171.243.48.66": "CA" },
                "provider_preferred_countries": { "muse": "CA" }
            }),
            &svc1,
        );

        let r1 = handle_get_next_proxy(
            &json!({
                "client_ip": "171.243.48.66",
                "provider": "muse",
                "round_robin": true,
                "session_id": "worker171_1@genrostore.com"
            }),
            &svc1,
        );
        assert_eq!(r1["status"], 200);

        let r2 = handle_get_next_proxy(
            &json!({
                "provider": "asus",
                "country": "US",
                "round_robin": true,
                "session_id": "asus_check_1"
            }),
            &svc1,
        );
        assert_eq!(r2["status"], 200);

        let r3 = handle_get_next_proxy(
            &json!({
                "client_ip": "171.243.48.66",
                "provider": "muse",
                "round_robin": true,
                "session_id": "worker171_2@genrostore.com"
            }),
            &svc1,
        );
        assert_eq!(r3["status"], 200);
    }

    // Ephemeral stdio-stream Worker #2: cold boot on same gateway.db after Worker #1 exited
    let svc2 = open_sqlite_service(&dir);
    let muse_analytics = svc2.build_provider_analytics(Some("muse"), None, 50);
    let muse_decs = muse_analytics["recent_dispatch_decisions"]
        .as_array()
        .expect("muse decisions array");
    assert_eq!(muse_decs.len(), 2);
    assert_eq!(muse_decs[0]["session_id"], "worker171_2@genrostore.com");
    assert_eq!(muse_decs[0]["requested_country"], "*->CA");
    assert_eq!(muse_decs[0]["selected_country"], "CA");
    assert_eq!(muse_decs[0]["resi_avoided"], true);
    assert_eq!(muse_decs[1]["session_id"], "worker171_1@genrostore.com");

    let all_analytics = svc2.build_provider_analytics(None, None, 50);
    let all_decs = all_analytics["recent_dispatch_decisions"]
        .as_array()
        .expect("all decisions array");
    assert_eq!(all_decs.len(), 3);
    assert_eq!(all_decs[0]["provider"], "muse");
    assert_eq!(all_decs[1]["provider"], "asus");
    assert_eq!(all_decs[2]["provider"], "muse");
}

#[test]
fn test_sqlite_auto_migrates_6_table_db_and_prunes_dispatch_decisions_to_200() {
    let dir = TempDir::new("sqlite_prune_200");
    let db_path = dir.path.join("gateway.db");

    // Seed a v1.72.1 6-table gateway.db WITHOUT mod_proxy_guard__dispatch_decisions
    {
        let conn = rusqlite::Connection::open(&db_path).expect("seed raw sqlite");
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
            CREATE TABLE mod_proxy_guard__metrics (id TEXT PRIMARY KEY NOT NULL, total_requests INTEGER NOT NULL, blocked_requests INTEGER NOT NULL, saved_bytes INTEGER NOT NULL, upstream_bytes INTEGER NOT NULL, metrics_json TEXT NOT NULL, updated_at INTEGER NOT NULL);
            CREATE TABLE mod_proxy_guard__request_logs (id TEXT PRIMARY KEY NOT NULL, timestamp TEXT NOT NULL, method TEXT NOT NULL, url TEXT NOT NULL, host TEXT NOT NULL, action TEXT NOT NULL, category TEXT NOT NULL, reason TEXT NOT NULL, bytes_saved INTEGER NOT NULL, client_ip TEXT, upstream_proxy TEXT);
            CREATE TABLE mod_proxy_guard__proxies (id TEXT PRIMARY KEY NOT NULL, name TEXT NOT NULL, host TEXT NOT NULL, port INTEGER NOT NULL, country TEXT, weight INTEGER NOT NULL, enabled INTEGER NOT NULL, failure_count INTEGER NOT NULL, success_count INTEGER NOT NULL, proxy_json TEXT NOT NULL, updated_at INTEGER NOT NULL);
            CREATE TABLE mod_proxy_guard__rules (id TEXT PRIMARY KEY NOT NULL, pattern TEXT NOT NULL, action TEXT NOT NULL, category TEXT NOT NULL, enabled INTEGER NOT NULL, rule_json TEXT NOT NULL, updated_at INTEGER NOT NULL);
            CREATE TABLE mod_proxy_guard__settings (key TEXT PRIMARY KEY NOT NULL, value_json TEXT NOT NULL, updated_at INTEGER NOT NULL);
            CREATE TABLE mod_proxy_guard__provider_health (proxy_id TEXT NOT NULL, provider TEXT NOT NULL, success_count INTEGER NOT NULL, failure_count INTEGER NOT NULL, cooldown_until INTEGER, last_leased_seq INTEGER NOT NULL, lease_count INTEGER NOT NULL, updated_at INTEGER NOT NULL, PRIMARY KEY (proxy_id, provider));",
        )
        .expect("create legacy 6 tables");
    }

    let svc = open_sqlite_service(&dir);
    let px = UpstreamProxy::parse(
        "https://asffo4al-3uw2r7x:pw@ca-059.totallyacdn.com:443",
        Some("CA-059"),
        Some("CA"),
        Some(vec!["static_ip".to_string()]),
    )
    .expect("parse CA-059");
    svc.add_proxy(px).expect("add proxy");

    for idx in 1..=215 {
        let resp = handle_get_next_proxy(
            &json!({
                "provider": "muse",
                "country": "CA",
                "round_robin": true,
                "session_id": format!("lease_seq_{idx}")
            }),
            &svc,
        );
        assert_eq!(resp["status"], 200);
    }

    let raw_conn = rusqlite::Connection::open(&db_path).expect("inspect sqlite");
    let reg_count: i64 = raw_conn
        .query_row(
            "SELECT COUNT(*) FROM module_tables WHERE module_id = 'proxy-guard'",
            [],
            |r| r.get(0),
        )
        .expect("count module_tables");
    assert_eq!(reg_count, 7);

    let row_count: i64 = raw_conn
        .query_row(
            "SELECT COUNT(*) FROM mod_proxy_guard__dispatch_decisions",
            [],
            |r| r.get(0),
        )
        .expect("count dispatch_decisions");
    assert_eq!(
        usize::try_from(row_count).unwrap_or(0),
        MAX_DISPATCH_DECISIONS
    );

    let svc_reloaded = open_sqlite_service(&dir);
    let analytics = svc_reloaded.build_provider_analytics(Some("muse"), None, 200);
    let decs = analytics["recent_dispatch_decisions"]
        .as_array()
        .expect("decisions");
    assert_eq!(decs.len(), 200);
    assert_eq!(decs[0]["session_id"], "lease_seq_215");
    assert_eq!(decs[199]["session_id"], "lease_seq_16");
}

#[test]
fn test_file_storage_adapter_persists_dispatch_decisions_across_restarts() {
    let dir = TempDir::new("file_dispatch_decisions");
    {
        let storage = Arc::new(FileStorageAdapter::new(&dir.path));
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
        let px = UpstreamProxy::parse(
            "https://asffo4al-3uw2r7x:pw@ca-067.totallyacdn.com:443",
            Some("CA-067"),
            Some("CA"),
            Some(vec!["static_ip".to_string()]),
        )
        .expect("parse CA-067");
        svc.add_proxy(px).expect("add proxy");
        let resp = handle_get_next_proxy(
            &json!({
                "provider": "muse",
                "country": "CA",
                "round_robin": true,
                "session_id": "file_persist_1"
            }),
            &svc,
        );
        assert_eq!(resp["status"], 200);
    }

    let storage2 = Arc::new(FileStorageAdapter::new(&dir.path));
    let pool2 = Arc::new(ProxyPool::new(
        Arc::clone(&storage2) as Arc<_>,
        ProxyRotationStrategy::RoundRobin,
    ));
    let svc2 = ProxyGuardService::new(
        Arc::clone(&storage2) as Arc<_>,
        Arc::clone(&storage2) as Arc<_>,
        pool2,
        3.5,
    );
    let analytics = svc2.build_provider_analytics(Some("muse"), None, 20);
    let decs = analytics["recent_dispatch_decisions"]
        .as_array()
        .expect("file decisions");
    assert_eq!(decs.len(), 1);
    assert_eq!(decs[0]["session_id"], "file_persist_1");
}
