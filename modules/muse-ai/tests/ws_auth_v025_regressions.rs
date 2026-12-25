//! Regression tests for `muse-ai v0.2.5`–`v0.4.3` WebSocket HTTP 403 authentication & HAR session fixes.

use muse_ai::config::Config;
use muse_ai::features::har::extract_muse_config_from_har;
use muse_ai::museai::accounts::{MuseAccount, MuseAccountPool};
use muse_ai::museai::session::{
    apply_muse_session_metadata, bootstrap_museai_config, bootstrap_museai_config_for_lease,
    bootstrap_museai_config_with_options, build_museai_ws_url,
};
use muse_ai::standalone::handlers::handle_request;
use muse_ai::standalone::service::MuseStandaloneService;
use serde_json::{json, Value};
use std::io::Write;
use std::net::TcpListener;
use std::sync::Mutex;

static ENV_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn sanitized_har_token_only_bootstrap_succeeds_without_cookie_and_warns_on_force_refresh() {
    let sanitized_har = json!({
        "log": {
            "entries": [
                {
                    "request": {
                        "method": "POST",
                        "url": "https://muse.ai/api/auth/check",
                        "headers": [],
                        "cookies": []
                    },
                    "response": {
                        "status": 200,
                        "content": {
                            "text": "{\"ok\":true,\"access_token\":\"ABRA_LIVE_HAR_TOKEN\",\"outcome\":\"validated\"}"
                        }
                    }
                },
                {
                    "request": {
                        "method": "GET",
                        "url": "https://muse.ai/api/session?vm_state=live",
                        "headers": [],
                        "cookies": []
                    },
                    "response": {
                        "status": 200,
                        "content": {
                            "text": "{\"status\":\"assigned\",\"vm_id\":\"5519984b-6b65-4014-8929-86b54a86f23c\",\"endpoint_url\":\"wss://5519984b-6b65-4014-8929-86b54a86f23c.metaaivm.com/\",\"vm_state\":\"UNKNOWN\"}"
                        }
                    }
                }
            ]
        }
    });

    let extracted =
        extract_muse_config_from_har(&serde_json::to_vec(&sanitized_har).unwrap()).unwrap();
    assert!(extracted.cookie.is_none());
    assert_eq!(
        extracted.access_token.as_deref(),
        Some("ABRA_LIVE_HAR_TOKEN")
    );
    assert_eq!(
        extracted.vm_id.as_deref(),
        Some("5519984b-6b65-4014-8929-86b54a86f23c")
    );

    // Unreachable loopback base_url proves token-only fast-path skips cookie REST calls.
    let cfg = Config {
        museai_base_url: "http://127.0.0.1:1".to_string(),
        museai_cookie: String::new(),
        museai_access_token: extracted.access_token.unwrap(),
        museai_vm_id: extracted.vm_id.unwrap(),
        museai_ws_url: extracted.ws_url.unwrap(),
        museai_notary_token: "delegation.unendorsed_cvm_blob".to_string(),
        ..Config::default()
    };

    let bootstrapped = bootstrap_museai_config(&cfg).expect("sanitized HAR fast-path must succeed");
    assert_eq!(bootstrapped.museai_access_token, "ABRA_LIVE_HAR_TOKEN");
    assert!(
        bootstrapped.museai_notary_token.is_empty(),
        "unendorsed delegation.* notary token must be stripped"
    );

    let ws_url = build_museai_ws_url(&bootstrapped, "req-sanitized").unwrap();
    assert_eq!(
        ws_url,
        "wss://hatch.metaaivm.com/v1/noise?vm_id=5519984b-6b65-4014-8929-86b54a86f23c&auth_token=ABRA_LIVE_HAR_TOKEN&app_id=hatch-web&request_id=req-sanitized"
    );

    let refresh_err = bootstrap_museai_config_with_options(&cfg, true)
        .expect_err("force_refresh without cookie must fail closed with actionable guidance");
    assert_eq!(refresh_err.kind(), std::io::ErrorKind::PermissionDenied);
    assert!(refresh_err.to_string().contains("sanitized"));
}

#[test]
fn har_parser_extracts_falco_post_fallback_when_auth_check_and_session_absent() {
    let falco_only_har = json!({
        "log": {
            "entries": [{
                "request": {
                    "method": "POST",
                    "url": "https://muse.ai/api/falco",
                    "headers": [],
                    "postData": {
                        "text": json!({
                            "user": {
                                "kind": "user",
                                "claims": ["at.ABRA_FALCO_CLAIM_TOK"]
                            },
                            "events": [{
                                "event": "hatch_web_ws_open",
                                "payload": "{\"vm_id\":\"5519984b-6b65-4014-8929-86b54a86f23c\",\"vm_hostname\":\"5519984b-6b65-4014-8929-86b54a86f23c.metaaivm.com\"}"
                            }]
                        }).to_string()
                    }
                },
                "response": { "status": 200, "content": { "text": "{\"ok\":true}" } }
            }]
        }
    });

    let extracted =
        extract_muse_config_from_har(&serde_json::to_vec(&falco_only_har).unwrap()).unwrap();
    assert_eq!(
        extracted.access_token.as_deref(),
        Some("ABRA_FALCO_CLAIM_TOK")
    );
    assert_eq!(
        extracted.vm_id.as_deref(),
        Some("5519984b-6b65-4014-8929-86b54a86f23c")
    );
    assert_eq!(
        extracted.ws_url.as_deref(),
        Some("wss://5519984b-6b65-4014-8929-86b54a86f23c.metaaivm.com/")
    );
}

#[test]
fn fresh_config_credentials_override_stale_ws_url_query_params_and_session_overwrites_stale_vm() {
    let mut cfg = Config {
        museai_ws_url: "wss://hatch.metaaivm.com/v1/noise?vm_id=stale-vm-old&auth_token=expired-old-tok&notary_token=delegation.raw_unendorsed"
            .to_string(),
        museai_vm_id: "stale-vm-old".to_string(),
        museai_access_token: "fresh-refreshed-tok".to_string(),
        museai_notary_token: String::new(),
        ..Config::default()
    };

    let live_session = json!({
        "status": "assigned",
        "vm_state": "RUNNING",
        "vm_id": "migrated-live-vm-99",
        "endpoint_url": "wss://migrated-live-vm-99.metaaivm.com/"
    });
    apply_muse_session_metadata(&mut cfg, &live_session);
    assert_eq!(cfg.museai_vm_id, "migrated-live-vm-99");
    assert_eq!(cfg.museai_ws_url, "wss://migrated-live-vm-99.metaaivm.com/");

    // Even if ws_url still carries stale query params, explicit Config fields win.
    cfg.museai_ws_url = "wss://hatch.metaaivm.com/v1/noise?vm_id=stale-vm-old&auth_token=expired-old-tok&notary_token=delegation.raw_unendorsed".to_string();
    let url = build_museai_ws_url(&cfg, "req-fresh").unwrap();
    assert!(url.contains("vm_id=migrated-live-vm-99"), "{url}");
    assert!(url.contains("auth_token=fresh-refreshed-tok"), "{url}");
    assert!(!url.contains("expired-old-tok"), "{url}");
    assert!(!url.contains("notary_token="), "{url}");
}

#[test]
fn cookie_backed_force_refresh_replaces_stale_har_token_and_remints_on_vm_migration() {
    let mock_muse = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = mock_muse.local_addr().unwrap().port();

    let server = std::thread::spawn(move || {
        // 1. Pre-wake on old VM
        let (mut c1, _) = mock_muse.accept().unwrap();
        let r1 = muse_ai::http::read_request(&mut c1).unwrap();
        assert_eq!(r1.path, "/api/hatch/vm/wake");
        let b1 = r#"{"status":"wake_requested"}"#;
        write!(
            c1,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b1}",
            b1.len()
        )
        .unwrap();
        drop(c1);

        // 2. /api/auth/check
        let (mut c2, _) = mock_muse.accept().unwrap();
        let r2 = muse_ai::http::read_request(&mut c2).unwrap();
        assert_eq!(r2.path, "/api/auth/check");
        let b2 = r#"{"ok":true,"access_token":"auth-check-tok"}"#;
        write!(
            c2,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b2}",
            b2.len()
        )
        .unwrap();
        drop(c2);

        // 3. Initial /api/hatch/token with force_refresh: true
        let (mut c3, _) = mock_muse.accept().unwrap();
        let r3 = muse_ai::http::read_request(&mut c3).unwrap();
        assert_eq!(r3.path, "/api/hatch/token");
        let body3: Value = serde_json::from_slice(&r3.body).unwrap();
        assert_eq!(body3["force_refresh"], true);
        assert_eq!(body3["vmName"], "stale-old-vm");
        let b3 = r#"{"token":"old-vm-token","notary_token":"delegation.must_be_ignored"}"#;
        write!(
            c3,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b3}",
            b3.len()
        )
        .unwrap();
        drop(c3);

        // 4. /api/session reveals migrated VM ID!
        let (mut c4, _) = mock_muse.accept().unwrap();
        let r4 = muse_ai::http::read_request(&mut c4).unwrap();
        assert_eq!(r4.path, "/api/session");
        let b4 = r#"{"status":"assigned","vm_state":"RUNNING","vm_id":"new-migrated-vm","endpoint_url":"wss://new-migrated-vm.metaaivm.com/"}"#;
        write!(
            c4,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b4}",
            b4.len()
        )
        .unwrap();
        drop(c4);

        // 5. Follow-up /api/hatch/token scoped to `new-migrated-vm`
        let (mut c5, _) = mock_muse.accept().unwrap();
        let r5 = muse_ai::http::read_request(&mut c5).unwrap();
        assert_eq!(r5.path, "/api/hatch/token");
        let body5: Value = serde_json::from_slice(&r5.body).unwrap();
        assert_eq!(body5["force_refresh"], true);
        assert_eq!(body5["vmName"], "new-migrated-vm");
        let b5 = r#"{"token":"fresh-new-vm-token","notary_token":"endorsed-notary-ok"}"#;
        write!(
            c5,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b5}",
            b5.len()
        )
        .unwrap();
    });

    let acc = MuseAccount {
        id: "acc-1".to_string(),
        label: "Primary".to_string(),
        base_url: format!("http://127.0.0.1:{port}"),
        cookie: "hatch_sess=live_cookie".to_string(),
        ws_url: "wss://stale-old-vm.metaaivm.com/".to_string(),
        vm_id: "stale-old-vm".to_string(),
        access_token: "STALE_EXPIRED_HAR_TOKEN".to_string(),
        notary_token: "delegation.old_unendorsed".to_string(),
        proxy_url: None,
        enabled: true,
    };
    let pool = MuseAccountPool::new(vec![acc.clone()], 2, 60, 300);
    let lease = pool
        .acquire_with_wait(&[], None, std::time::Duration::from_secs(2))
        .unwrap();
    let base_cfg = acc.apply_to_config(&Config::default());

    let (refreshed, used_cache) =
        bootstrap_museai_config_for_lease(&base_cfg, &pool, &lease, true).unwrap();
    assert!(!used_cache);
    assert_eq!(refreshed.museai_vm_id, "new-migrated-vm");
    assert_eq!(
        refreshed.museai_ws_url,
        "wss://new-migrated-vm.metaaivm.com/"
    );
    assert_eq!(refreshed.museai_access_token, "fresh-new-vm-token");
    assert_eq!(refreshed.museai_notary_token, "endorsed-notary-ok");

    server.join().unwrap();
}

#[test]
fn initial_cookie_bootstrap_supersedes_abra_token_with_hatch_edge_jwt_and_remints_on_vm_discovery()
{
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let bind_addr = listener.local_addr().unwrap();
    let assigned_vm = "ee3da572-3e13-474d-9b10-2c8abf447cb3";

    let worker = std::thread::spawn(move || {
        let sequence: [(&str, Option<&str>, &str, &str); 4] = [
            (
                "/api/auth/check",
                None,
                "200 OK",
                r#"{"ok":true,"access_token":"ABRAQWZAN_BROWSER_OAUTH_ONLY"}"#,
            ),
            ("/api/hatch/token", None, "400 Bad Request", "{}"),
            (
                "/api/session",
                None,
                "200 OK",
                r#"{"status":"assigned","vm_state":"RUNNING","vm_id":"ee3da572-3e13-474d-9b10-2c8abf447cb3","endpoint_url":"wss://ee3da572-3e13-474d-9b10-2c8abf447cb3.metaaivm.com/"}"#,
            ),
            (
                "/api/hatch/token",
                Some("ee3da572-3e13-474d-9b10-2c8abf447cb3"),
                "200 OK",
                r#"{"token":"muse-secret-edge-eyJlive","notary_token":"endorsement.v1.signed"}"#,
            ),
        ];
        for (expected_route, expected_vm_field, code_phrase, payload) in sequence {
            let (mut stream, _) = listener.accept().unwrap();
            let req = muse_ai::http::read_request(&mut stream).unwrap();
            assert_eq!(req.path, expected_route);
            if let Some(vm_val) = expected_vm_field {
                let decoded: Value = serde_json::from_slice(&req.body).unwrap();
                assert_eq!(decoded["vmName"], vm_val);
            }
            let reply = format!(
                "HTTP/1.1 {code_phrase}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                payload.len()
            );
            stream.write_all(reply.as_bytes()).unwrap();
        }
    });

    let cold_cfg = Config {
        museai_base_url: format!("http://{bind_addr}"),
        museai_cookie: "hatch_sess=cold_cookie".to_string(),
        museai_notary_token: "endorsement.v1.stale_cached".to_string(),
        ..Config::default()
    };
    let resolved = bootstrap_museai_config(&cold_cfg).unwrap();
    assert_eq!(resolved.museai_vm_id, assigned_vm);
    assert_eq!(resolved.museai_access_token, "muse-secret-edge-eyJlive");
    assert_eq!(resolved.museai_notary_token, "endorsement.v1.signed");
    let ws = build_museai_ws_url(&resolved, "req-v043").unwrap();
    assert!(ws.contains("auth_token=muse-secret-edge-eyJlive"), "{ws}");
    assert!(ws.contains("notary_token=endorsement.v1.signed"), "{ws}");
    worker.join().unwrap();
}

#[test]
fn standalone_har_import_surfaces_sanitized_warning_and_prevents_cross_vm_cookie_leak() {
    let _env_guard = ENV_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let dir = std::env::temp_dir().join(format!("muse_v025_har_test_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    std::env::set_var("MUSE_AI_DISABLE_BG_CLEANUP", "1");
    std::env::set_var("GW_STATE_DIR", dir.join("state"));
    std::env::set_var("GW_MODULE_DB_PATH", dir.join("gateway.db"));
    std::env::set_var("GW_MODULE_DB_PREFIX", "mod_muse_v025__");
    let svc = MuseStandaloneService::new(dir.clone()).unwrap();

    // Seed account-1 with Account A's cookie & vm-a
    let har_a = json!({
        "log": {
            "entries": [{
                "request": {
                    "url": "https://muse.ai/api/session",
                    "headers": [{"name": "Cookie", "value": "hatch_sess=cookie_account_A"}]
                },
                "response": {
                    "content": { "text": "{\"vm_id\":\"vm-account-A\",\"endpoint_url\":\"wss://vm-account-A.metaaivm.com/\"}" }
                }
            }]
        }
    });
    let r1 = handle_request(
        &json!({
            "method": "POST",
            "path": "/custom/muse-ai/har/import?account_id=shared-slot&label=Slot",
            "body": har_a.to_string()
        }),
        &svc,
    );
    assert_eq!(r1["status"], 200);

    // Import sanitized HAR for Account B (`vm-account-B`, NO cookie) into the same slot:
    // must NOT keep Account A's cookie paired with Account B's VM, and must surface warning!
    let har_b_sanitized = json!({
        "log": {
            "entries": [
                {
                    "request": { "url": "https://muse.ai/api/auth/check", "headers": [] },
                    "response": { "content": { "text": "{\"ok\":true,\"access_token\":\"ABRA_B\"}" } }
                },
                {
                    "request": { "url": "https://muse.ai/api/session?vm_state=live", "headers": [] },
                    "response": { "content": { "text": "{\"vm_id\":\"vm-account-B\",\"endpoint_url\":\"wss://vm-account-B.metaaivm.com/\"}" } }
                }
            ]
        }
    });
    let r2 = handle_request(
        &json!({
            "method": "POST",
            "path": "/custom/muse-ai/har/import?account_id=shared-slot&label=Slot",
            "body": har_b_sanitized.to_string()
        }),
        &svc,
    );
    assert_eq!(r2["status"], 200);
    let body2: Value = serde_json::from_str(r2["body"].as_str().unwrap()).unwrap();
    assert_eq!(body2["cookie_missing_in_har"], true);
    assert_eq!(body2["has_cookie"], false);
    assert!(body2["warning"].as_str().unwrap().contains("sanitized HAR"));

    let stored = svc
        .pool()
        .accounts()
        .into_iter()
        .find(|a| a.id == "shared-slot")
        .unwrap();
    assert!(stored.cookie.is_empty());
    assert_eq!(stored.vm_id, "vm-account-B");
    assert_eq!(stored.access_token, "ABRA_B");

    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn multi_scene_quota_limit_retries_to_next_account_and_never_duplicates_scene_prefix() {
    use muse_ai::museai::chat::{is_muse_quota_or_rate_limit_text, MuseChatStream};
    use muse_ai::museai::video::create_video_with_completion;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    assert!(is_muse_quota_or_rate_limit_text(
        "You've reached your daily limit for video generation. Please try again tomorrow."
    ));
    assert!(is_muse_quota_or_rate_limit_text(
        "Video quota exceeded. Too many requests."
    ));

    // Stream record with `rate_limited` status maps to `ErrorKind::WouldBlock`
    let mut stream = MuseChatStream {
        session_id: Some("00000000-0000-4000-8000-000000000099".to_string()),
        ..Default::default()
    };
    let stream_err = stream
        .record(&json!({
            "event": "task.status",
            "payload": { "status": "rate_limited", "reason": "video_quota" }
        }))
        .unwrap_err();
    assert_eq!(stream_err.kind(), std::io::ErrorKind::WouldBlock);

    let _env_guard = ENV_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // 1. Scene 3/3 hits Muse quota on attempt 1 and succeeds on failover attempt 2
    let dir = std::env::temp_dir().join(format!("muse_v025_quota_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    std::env::set_var("GW_STATE_DIR", &dir);

    let job_ok = format!("msj-quota-recover-{}", uuid::Uuid::new_v4());
    let req_ok = json!({
        "id": job_ok,
        "model": "muse-video",
        "aspect_ratio": "9:16",
        "scenes": [
            {"prompt": "scene 1", "duration": 10},
            {"prompt": "scene 2", "duration": 10},
            {"prompt": "scene 3", "duration": 10}
        ]
    });
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_cl = Arc::clone(&calls);
    let res = create_video_with_completion(
        &serde_json::to_vec(&req_ok).unwrap(),
        &Config::default(),
        move |_req, _cfg, _wait| {
            let step = calls_cl.fetch_add(1, Ordering::SeqCst);
            match step {
                0 => Ok(json!({"choices":[{"message":{"content":"https://muse.ai/files/c1.mp4"}}]}).to_string()),
                1 => Ok(json!({"choices":[{"message":{"content":"https://muse.ai/files/c2.mp4"}}]}).to_string()),
                2 => Ok(json!({"choices":[{"message":{"content":"You've reached your daily limit for video generation."}}]}).to_string()),
                _ => Ok(json!({"choices":[{"message":{"content":"https://muse.ai/files/c3.mp4"}}]}).to_string()),
            }
        },
    )
    .expect("Scene 3 quota failure must retry and succeed on failover");
    assert_eq!(res["completed_scenes"], 3);
    assert_eq!(calls.load(Ordering::SeqCst), 4);

    // 2. When all attempts fail without artifact on Scene 3/6, error formats `Scene 3/6 failed:` ONCE (never twice!)
    let job_fail = format!("msj-nodupe-{}", uuid::Uuid::new_v4());
    let req_fail = json!({
        "id": job_fail,
        "model": "muse-video",
        "aspect_ratio": "9:16",
        "duration": 60,
        "prompt": "60s product showcase"
    });
    let fail_calls = Arc::new(AtomicUsize::new(0));
    let fail_calls_cl = Arc::clone(&fail_calls);
    let err = create_video_with_completion(
        &serde_json::to_vec(&req_fail).unwrap(),
        &Config::default(),
        move |_req, _cfg, _wait| {
            let step = fail_calls_cl.fetch_add(1, Ordering::SeqCst);
            if step < 2 {
                Ok(json!({"choices":[{"message":{"content":format!("https://muse.ai/files/s{step}.mp4")}}]}).to_string())
            } else {
                Ok(json!({"choices":[{"message":{"content":"I'm sorry, something went wrong."}}]}).to_string())
            }
        },
    )
    .expect_err("Scene 3/6 missing artifact after retries must fail");
    let err_str = err.to_string();
    assert_eq!(
        err_str.matches("Scene 3/6 failed:").count(),
        1,
        "must never duplicate Scene 3/6 failed prefix: {err_str}"
    );
    let persisted = muse_ai::museai::load_video_job(&job_fail).unwrap();
    assert_eq!(
        persisted
            .error
            .as_deref()
            .unwrap()
            .matches("Scene 3/6 failed:")
            .count(),
        1
    );

    let _ = std::fs::remove_dir_all(dir);
}
