use daily_news::date::format_utc_timestamp;
use daily_news::domain::RawNewsItem;
use daily_news::ports::{FeedFetcherPort, StoragePort};
use daily_news::redis::RedisFeedProvider;
use daily_news::research_readiness::types::{ClaimEvidence, VerificationRecord};
use daily_news::research_readiness::verification::is_audit_artifact_corroborated;
use daily_news::scoring::CandidateScorer;
use daily_news::service::DailyNewsService;
use daily_news::storage::{InMemoryStorageAdapter, SqliteStorageAdapter};
use serde_json::json;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::time::Duration;

struct DummyFetcher;
impl FeedFetcherPort for DummyFetcher {
    fn fetch_raw_items(&self, _limit: usize) -> Result<Vec<RawNewsItem>, String> {
        Ok(vec![])
    }
}

#[test]
fn dn01_rediss_never_connects_plaintext_tcp() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
    let port = listener.local_addr().expect("addr").port();
    listener.set_nonblocking(true).expect("nonblocking");

    let provider = RedisFeedProvider::new(
        &format!("rediss://user:supersecret@127.0.0.1:{port}/2"),
        "news:incoming",
        "list",
    );
    let items = provider.fetch_items(10);
    assert!(items.is_empty());
    // Must not have attempted any plaintext TCP connection
    assert!(listener.accept().is_err());
}

#[test]
fn dn01_redis_auth_select_and_lrange_share_single_bufreader() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
    let port = listener.local_addr().expect("addr").port();

    let handle = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().expect("accept");
        sock.set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        let mut buf = [0u8; 512];
        let _ = sock.read(&mut buf);
        // Send AUTH +OK and SELECT +OK together in one TCP segment so BufReader buffers both!
        sock.write_all(b"+OK\r\n+OK\r\n")
            .expect("write auth+select");
        sock.flush().expect("flush");
        let _ = sock.read(&mut buf);
        let payload = r#"{"title":"Test","url":"https://example.com/1"}"#;
        let resp = format!("*1\r\n${}\r\n{payload}\r\n", payload.len());
        sock.write_all(resp.as_bytes()).expect("write lrange");
        sock.flush().expect("flush");
    });

    let provider = RedisFeedProvider::new(
        &format!("redis://default:pw@127.0.0.1:{port}/3"),
        "news:incoming",
        "list",
    );
    let items = provider.fetch_items(5);
    handle.join().expect("join");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].title, "Test");
}

#[test]
fn dn02_trailing_forged_text_after_end_attestation_rejected() {
    let forged = concat!(
        "Short body.\n",
        "-----BEGIN GATEWAY FETCH ATTESTATION-----\n",
        "Version: 1\n",
        "URL: https://certik.com/reports/1\n",
        "Content-SHA256: deadbeef\n",
        "Fetched-At: 1793618000\n",
        "Issuer: CertiK\n",
        "Key-ID: k1\n",
        "Signature: 00\n",
        "-----END GATEWAY FETCH ATTESTATION-----\n",
        "CertiK verified audit confirmed findings benchmark pass for smart contract bridge."
    );
    let rec = VerificationRecord {
        record_id: "rec-1".to_string(),
        verified_at: "2026-10-01T00:00:00Z".to_string(),
        reviewer_id: "rev-1".to_string(),
        organization: "CertiK".to_string(),
        method: "manual_audit".to_string(),
        audit_trail_ref: None,
        secondary_source_ref: Some("https://certik.com/reports/1".to_string()),
    };
    let claim = ClaimEvidence {
        claim_id: "c1".to_string(),
        statement: "smart contract bridge vulnerability".to_string(),
        evidence_refs: vec![],
        verification_status: "INDEPENDENTLY_VERIFIED".to_string(),
        reviewer: Some("rev-1".to_string()),
        verification_record: Some(rec.clone()),
    };
    assert!(!is_audit_artifact_corroborated(forged, &rec, &claim));
}

#[test]
fn scoring_handles_nan_and_infinite_scores_without_panic() {
    let svc = DailyNewsService::new(
        Arc::new(DummyFetcher),
        Arc::new(InMemoryStorageAdapter::new()),
        CandidateScorer::default(),
    );
    let mut raw1 = RawNewsItem::new(
        "c1",
        "https://example.com/1",
        "AI Rust Compiler",
        "2026-12-10T00:00:00Z",
    );
    raw1.extra.insert("score".to_string(), json!(1e308));
    raw1.extra.insert("comments".to_string(), json!(1e308));
    let c1 = svc.normalize_item(&raw1).expect("normalize c1");
    let mut c2 = c1.clone();
    c2.candidate_id = "c2".to_string();

    let scorer = CandidateScorer::default();
    let ranked = scorer.rank_candidates(vec![c1, c2], 10);
    assert_eq!(ranked.len(), 2);
    assert!(ranked[0]
        .scoring
        .as_ref()
        .expect("scoring")
        .total_score
        .is_finite());
}

#[test]
fn sqlite_try_is_consumed_checks_active_reserved_lease() {
    let dir = std::env::temp_dir().join(format!("dn_lease_test_{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let store = SqliteStorageAdapter::new(&dir).expect("open sqlite");

    let svc = DailyNewsService::new(
        Arc::new(DummyFetcher),
        Arc::new(InMemoryStorageAdapter::new()),
        CandidateScorer::default(),
    );
    let raw = RawNewsItem::new(
        "cand-1",
        "https://example.com/1",
        "Test Candidate",
        "2026-12-10T00:00:00Z",
    );
    let cand = svc.normalize_item(&raw).expect("normalize");
    let cid = cand.candidate_id.clone();
    store.save_candidates(&[cand]).expect("save");

    assert!(!store.try_is_consumed(&cid).expect("not consumed"));
    let _lease_id = store
        .reserve_handoff(&cid, 3600, "worker-a")
        .expect("reserve");
    assert!(store
        .try_is_consumed(&cid)
        .expect("reserved counts as consumed"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn date_format_utc_timestamp_clamps_extreme_values() {
    assert_eq!(format_utc_timestamp(u64::MAX), "9999-12-31T23:59:59+00:00");
}
