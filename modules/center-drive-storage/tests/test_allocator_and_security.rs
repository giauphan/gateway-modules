//! Adversarial AppSec, Load-Balancer Property & SQLite WAL Concurrency Tests
//! for `center-drive-storage` (`v0.1.0`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::pedantic
)]

use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::json;

use center_drive_storage::crypto::{constant_time_eq, sha256_hex, TokenVault};
use center_drive_storage::domain::{
    rank_and_select_accounts, AccountId, AllocationStrategy, CenterDriveConfig, DomainError,
    DriveAccountRecord, DriveAuthMode, FolderPlacementPolicy, SafeFileName, VirtualFolder,
    VirtualPath, LEASE_SENTINEL_UPLOAD,
};
use center_drive_storage::handlers::handle_request;
use center_drive_storage::ports::{AcquireLeaseRequest, StoragePort, UrlFetchPort};
use center_drive_storage::service::{CenterDriveService, UpsertAccountInput};
use center_drive_storage::storage::SqliteDriveStorage;
use center_drive_storage::transport::{
    is_forbidden_ssrf_ip, GoogleDriveV3Client, LiveGoogleOAuthClient, SsrfGuardedUrlFetcher,
};

const TEST_MASTER_KEY: &str = "test-master-key-32bytes-secret!!";
const WRONG_MASTER_KEY: &str = "wrong-master-key-32bytes-other!!";
const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * 1024 * 1024;

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("{prefix}_{}_{nanos}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn db_path(&self) -> PathBuf {
        self.0.join("center_drive_storage.sqlite3")
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn make_account(id: &str, limit_bytes: u64, used_bytes: u64) -> DriveAccountRecord {
    DriveAccountRecord {
        id: AccountId::parse(id).unwrap(),
        email: format!("{id}@example.com"),
        display_name: id.to_string(),
        auth_mode: DriveAuthMode::OAuthPkce,
        access_token: Some(format!("ya29.{id}")),
        refresh_token: Some(format!("1//ref-{id}")),
        token_expires_at: Some(4_000_000_000),
        quota_limit_bytes: limit_bytes,
        quota_used_bytes: used_bytes,
        quota_trash_bytes: 0,
        reserved_bytes: 0,
        weight: 1,
        enabled: true,
        root_drive_folder_id: Some(format!("root-{id}")),
        cooldown_until: None,
        cooldown_reason: None,
        upload_count: 0,
        last_assigned_at: None,
        last_synced_at: Some(1_766_000_000),
        created_at: 1_766_000_000,
        updated_at: 1_766_000_000,
    }
}

fn make_folder(path: &str, policy: FolderPlacementPolicy, pref: Option<&str>) -> VirtualFolder {
    VirtualFolder {
        id: format!("vf-{}", path.trim_matches('/').replace('/', "_")),
        path: VirtualPath::parse(path).unwrap(),
        placement_policy: policy,
        preferred_account_id: pref.map(|p| AccountId::parse(p).unwrap()),
        file_count: 0,
        total_bytes: 0,
        created_at: 1_766_000_000,
        updated_at: 1_766_000_000,
    }
}

#[test]
fn path_traversal_and_filename_injection_rejected() {
    for raw in [
        "/../etc/passwd",
        "/a/../../b",
        "/projects\\secret",
        "/a/b\0.txt",
        "/a/./b",
        "../esc",
    ] {
        assert!(
            VirtualPath::parse(raw).is_err(),
            "VirtualPath must reject {raw:?}"
        );
    }
    assert_eq!(
        VirtualPath::parse("/datasets/batch1/").unwrap().as_str(),
        "/datasets/batch1"
    );

    for raw in [
        "../secret",
        "a/b.txt",
        "a\\b.txt",
        "",
        "   ",
        "a\0b",
        "a\nb",
        "a\rb",
        ".",
        "..",
    ] {
        assert!(
            SafeFileName::parse(raw).is_err(),
            "SafeFileName must reject {raw:?}"
        );
    }
}

#[test]
fn ssrf_ip_filter_and_redirect_blocking() {
    for raw in [
        "127.0.0.1",
        "::1",
        "10.0.0.1",
        "172.16.5.4",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.1.1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
    ] {
        let ip: IpAddr = raw.parse().unwrap();
        assert!(is_forbidden_ssrf_ip(ip), "must block {raw}");
    }
    for raw in ["8.8.8.8", "1.1.1.1"] {
        assert!(
            !is_forbidden_ssrf_ip(raw.parse().unwrap()),
            "must allow {raw}"
        );
    }

    let prod_fetcher = SsrfGuardedUrlFetcher::production();
    for url in [
        "http://example.com/file.bin",
        "http://127.0.0.1/secret",
        "https://169.254.169.254/latest/meta-data/",
        "https://[::ffff:169.254.169.254]/latest/meta-data/",
    ] {
        assert!(
            prod_fetcher.fetch_bytes(url, MIB as usize).is_err(),
            "must reject {url}"
        );
    }

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = Arc::clone(&stop);
    let handle = thread::spawn(move || {
        if let Ok((mut s, _)) = listener.accept() {
            let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf);
            let _ = s.write_all(
                b"HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
        }
        stop_c.store(true, Ordering::Release);
    });
    let test_fetcher = SsrfGuardedUrlFetcher::new_for_test_loopback();
    assert!(test_fetcher
        .fetch_bytes(&format!("http://127.0.0.1:{port}/redir"), 1024)
        .is_err());
    let _ = handle.join();
}

#[test]
fn token_vault_aes256_gcm_seals_fails_closed_and_redacts_sqlite_and_http() {
    assert!(constant_time_eq(b"alpha-token", b"alpha-token"));
    assert!(!constant_time_eq(b"alpha-token", b"alpha-tokeX"));
    assert_eq!(sha256_hex(b"hello").len(), 64);

    let vault = TokenVault::from_optional_secret(Some(TEST_MASTER_KEY));
    let wrong_vault = TokenVault::from_optional_secret(Some(WRONG_MASTER_KEY));
    let secret_access = "ya29.super_secret_drive_access_token";
    let secret_refresh = "1//0e_super_secret_drive_refresh_token";

    let sealed = vault.seal_token(secret_access).unwrap();
    assert!(sealed.starts_with("enc:v1:"));
    assert!(!sealed.contains(secret_access));
    assert_eq!(vault.open_token(&sealed).unwrap(), secret_access);
    assert!(wrong_vault.open_token(&sealed).is_err());

    let tmp = TempDir::new("cds_vault_redact");
    let storage = Arc::new(SqliteDriveStorage::open(&tmp.db_path(), vault).unwrap());
    let service = CenterDriveService::new(
        storage,
        Arc::new(GoogleDriveV3Client::default()),
        Arc::new(LiveGoogleOAuthClient::new(None, None, None)),
        Arc::new(SsrfGuardedUrlFetcher::production()),
    );
    service
        .upsert_account(UpsertAccountInput {
            account_id: Some("acct-redact".into()),
            email: Some("redact@example.com".into()),
            access_token: Some(secret_access.into()),
            refresh_token: Some(secret_refresh.into()),
            verify_quota: false,
            ..UpsertAccountInput::default()
        })
        .unwrap();

    let raw_db = String::from_utf8_lossy(&std::fs::read(tmp.db_path()).unwrap()).into_owned();
    assert!(!raw_db.contains(secret_access), "access token leaked in DB");
    assert!(
        !raw_db.contains(secret_refresh),
        "refresh token leaked in DB"
    );

    for route in [
        "/custom/center-drive-storage/accounts",
        "/custom/center-drive-storage/config",
    ] {
        let resp = handle_request(&json!({ "method": "GET", "path": route }), &service);
        assert_eq!(resp["status"], 200);
        let body_str = resp["body"].as_str().unwrap();
        assert!(!body_str.contains(secret_access));
        assert!(!body_str.contains(secret_refresh));
    }
}

#[test]
fn load_balancing_strategies_and_spillover_invariants() {
    let now = 1_766_000_000;
    let mut cfg = CenterDriveConfig {
        strategy: AllocationStrategy::MostFreeSpace,
        reserve_margin_bytes: 512 * MIB,
        max_fill_ratio: 0.90,
        ..CenterDriveConfig::default()
    };

    let plan = rank_and_select_accounts(
        &[
            make_account("acct-a", 15 * GIB, 3 * GIB),
            make_account("acct-b", 30 * GIB, 12 * GIB),
        ],
        None,
        &[],
        GIB,
        &cfg,
        now,
        &[],
    )
    .unwrap();
    assert_eq!(plan.chosen_account_id.as_str(), "acct-b");

    cfg.strategy = AllocationStrategy::WeightedFreeRatio;
    let bound_id = AccountId::parse("acct-15g").unwrap();
    let wplan = rank_and_select_accounts(
        &[
            make_account("acct-15g", 15 * GIB, 3 * GIB),
            make_account("acct-2t", 2048 * GIB, 415 * GIB),
        ],
        None,
        &[bound_id],
        100 * MIB,
        &cfg,
        now,
        &[],
    )
    .unwrap();
    assert_eq!(wplan.chosen_account_id.as_str(), "acct-15g");

    let folder_aff = make_folder(
        "/datasets/batch1",
        FolderPlacementPolicy::FolderAffinity,
        None,
    );
    let bound_a = vec![AccountId::parse("acct-a").unwrap()];
    let stay = rank_and_select_accounts(
        &[
            make_account("acct-a", 10 * GIB, 5 * GIB),
            make_account("acct-b", 20 * GIB, GIB),
        ],
        Some(&folder_aff),
        &bound_a,
        500 * MIB,
        &cfg,
        now,
        &[],
    )
    .unwrap();
    assert_eq!(stay.chosen_account_id.as_str(), "acct-a");

    let spill = rank_and_select_accounts(
        &[
            make_account("acct-a", 10 * GIB, 8800 * MIB),
            make_account("acct-b", 20 * GIB, GIB),
        ],
        Some(&folder_aff),
        &bound_a,
        GIB,
        &cfg,
        now,
        &[],
    )
    .unwrap();
    assert_eq!(spill.chosen_account_id.as_str(), "acct-b");

    let folder_pin = make_folder(
        "/vault/tax-2026",
        FolderPlacementPolicy::PinnedAccount,
        Some("acct-pinned"),
    );
    let pin_err = rank_and_select_accounts(
        &[
            make_account("acct-pinned", 10 * GIB, 9 * GIB),
            make_account("acct-b", 50 * GIB, GIB),
        ],
        Some(&folder_pin),
        &[],
        GIB,
        &cfg,
        now,
        &[],
    )
    .unwrap_err();
    assert_eq!(pin_err.http_status(), 507);
}

#[test]
fn concurrent_multi_thread_lease_conservation_zero_double_allocation() {
    let tmp = TempDir::new("cds_wal_leases");
    let vault = TokenVault::from_optional_secret(Some(TEST_MASTER_KEY));
    let db_path = tmp.db_path();
    let seed = SqliteDriveStorage::open(&db_path, vault.clone()).unwrap();
    for id in ["acct-pool-1", "acct-pool-2"] {
        seed.upsert_account(&make_account(id, 1000 * MIB, 0))
            .unwrap();
    }

    let threads = 8usize;
    let file_size = 400 * MIB;
    let margin = 100 * MIB;
    let barrier = Arc::new(Barrier::new(threads));

    let handles: Vec<_> = (0..threads)
        .map(|idx| {
            let p = db_path.clone();
            let v = vault.clone();
            let b = Arc::clone(&barrier);
            thread::spawn(move || {
                let st = SqliteDriveStorage::open(&p, v).unwrap();
                let first = AccountId::parse(if idx % 2 == 0 {
                    "acct-pool-1"
                } else {
                    "acct-pool-2"
                })
                .unwrap();
                let second = AccountId::parse(if idx % 2 == 0 {
                    "acct-pool-2"
                } else {
                    "acct-pool-1"
                })
                .unwrap();
                b.wait();
                st.acquire_lease(&AcquireLeaseRequest {
                    account_id: &first,
                    size_bytes: file_size,
                    reserve_margin_bytes: margin,
                    max_fill_ratio: 0.95,
                    sentinel: LEASE_SENTINEL_UPLOAD,
                    ttl_secs: 900,
                    now: 1_766_000_000,
                })
                .or_else(|_| {
                    st.acquire_lease(&AcquireLeaseRequest {
                        account_id: &second,
                        size_bytes: file_size,
                        reserve_margin_bytes: margin,
                        max_fill_ratio: 0.95,
                        sentinel: LEASE_SENTINEL_UPLOAD,
                        ttl_secs: 900,
                        now: 1_766_000_000,
                    })
                })
            })
        })
        .collect();

    let (mut ok, mut full) = (0usize, 0usize);
    for h in handles {
        match h.join().unwrap() {
            Ok(_) => ok += 1,
            Err(DomainError::InsufficientStorage(_)) => full += 1,
            Err(other) => assert_eq!(
                other.http_status(),
                507,
                "unexpected lease error: {other:?}"
            ),
        }
    }
    assert_eq!(ok, 4, "4x 400 MiB fit inside 2x (1000 - 100) MiB");
    assert_eq!(full, 4, "remaining 4 concurrent leases must fail closed");
    let reserved: u64 = seed
        .list_accounts()
        .unwrap()
        .iter()
        .map(|a| a.reserved_bytes)
        .sum();
    assert_eq!(reserved, 4 * file_size);
}
