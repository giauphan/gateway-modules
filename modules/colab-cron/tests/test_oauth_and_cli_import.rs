use colab_cron::handlers::handle_request;
use colab_cron::ports::{ClockPort, NoopDispatcher};
use colab_cron::service::ColabCronService;
use colab_cron::storage::FileStorageAdapter;
use colab_cron::transport::oauth::LiveOAuthAdapter;
use serde_json::{json, Value};
use std::error::Error;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

struct StaticClock(u64);
impl ClockPort for StaticClock {
    fn now_secs(&self) -> u64 {
        self.0
    }
}

fn temp_dir(label: &str) -> Result<PathBuf, Box<dyn Error>> {
    let dir = std::env::temp_dir().join(format!("colab_cron_{label}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn spawn_mock_oauth_server() -> Result<(String, Arc<AtomicUsize>), Box<dyn Error>> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let base_url = format!("http://127.0.0.1:{}", addr.port());
    let refresh_count = Arc::new(AtomicUsize::new(0));
    let refresh_counter = Arc::clone(&refresh_count);

    std::thread::spawn(move || {
        for stream_res in listener.incoming().take(12) {
            let Ok(mut stream) = stream_res else { break };
            let mut reader = BufReader::new(&stream);
            let mut request_line = String::new();
            if reader.read_line(&mut request_line).is_err() {
                continue;
            }
            let mut content_length = 0usize;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
                    break;
                }
                if let Some((k, v)) = line.split_once(':') {
                    if k.eq_ignore_ascii_case("content-length") {
                        content_length = v.trim().parse().unwrap_or(0);
                    }
                }
            }
            let mut body_bytes = vec![0u8; content_length];
            if content_length > 0 && reader.read_exact(&mut body_bytes).is_err() {
                continue;
            }
            let body_str = String::from_utf8_lossy(&body_bytes);

            let (status, resp_json) = if request_line.starts_with("POST /token ") {
                if body_str.contains("grant_type=refresh_token") {
                    refresh_counter.fetch_add(1, Ordering::SeqCst);
                    (
                        "200 OK",
                        json!({
                            "access_token": "ya29.refreshed_access_token_v2",
                            "refresh_token": "1//mock_refresh_token_keep",
                            "expires_in": 3600,
                            "token_type": "Bearer"
                        })
                        .to_string(),
                    )
                } else {
                    (
                        "200 OK",
                        json!({
                            "access_token": "ya29.initial_access_token_v1",
                            "refresh_token": "1//mock_refresh_token_keep",
                            "expires_in": 3600,
                            "token_type": "Bearer"
                        })
                        .to_string(),
                    )
                }
            } else if request_line.starts_with("GET /userinfo ") {
                (
                    "200 OK",
                    json!({
                        "email": "oauth.user@example.com",
                        "verified_email": true
                    })
                    .to_string(),
                )
            } else {
                ("404 Not Found", json!({"error": "not found"}).to_string())
            };

            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_json}",
                resp_json.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    Ok((base_url, refresh_count))
}

fn parse_body_json(resp: &Value) -> Result<Value, Box<dyn Error>> {
    let raw = resp
        .get("body")
        .and_then(Value::as_str)
        .ok_or("missing response body")?;
    Ok(serde_json::from_str(raw)?)
}

fn build_oauth_service(
    label: &str,
    mock_base: Option<&str>,
    cli_dir: PathBuf,
) -> Result<ColabCronService, Box<dyn Error>> {
    let data_dir = temp_dir(label)?;
    let storage = Arc::new(FileStorageAdapter::try_new(&data_dir)?);
    let oauth = Arc::new(LiveOAuthAdapter::new(
        mock_base.map(|b| format!("{b}/token")),
        mock_base.map(|b| format!("{b}/userinfo")),
        Some(cli_dir),
        None,
    ));
    Ok(ColabCronService::new(
        storage,
        Arc::new(NoopDispatcher),
        Arc::new(NoopDispatcher),
        Arc::new(StaticClock(1_700_000_000)),
    )?
    .with_oauth(oauth))
}

#[test]
fn oauth_pkce_login_token_copy_and_refresh_flow() -> Result<(), Box<dyn Error>> {
    let cli_dir = temp_dir("cli_empty")?;
    let (mock_base, refresh_count) = spawn_mock_oauth_server()?;
    let svc = build_oauth_service("oauth_flow", Some(&mock_base), cli_dir)?;

    // Without admin_api_token configured, /accounts/token must fail closed (401)
    let fail_closed = handle_request(
        &json!({
            "method": "POST",
            "path": "/accounts/token",
            "body": json!({ "account_id": "acct-google-1" }).to_string()
        }),
        &svc,
    );
    assert_eq!(fail_closed.get("status").and_then(Value::as_u64), Some(401));

    let cfg_resp = handle_request(
        &json!({
            "method": "PUT",
            "path": "/config",
            "body": json!({
                "oauth_client_id": "mock-client-id.apps.googleusercontent.com",
                "oauth_client_secret": "mock-client-secret",
                "admin_api_token": "oauth-admin-secret-77"
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(cfg_resp.get("status").and_then(Value::as_u64), Some(200));
    let cfg_body_raw = cfg_resp["body"].as_str().ok_or("missing cfg body")?;
    assert!(!cfg_body_raw.contains("mock-client-secret"));
    assert!(!cfg_body_raw.contains("oauth-admin-secret-77"));

    let start_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/oauth/start",
            "body": json!({
                "account_id": "acct-google-1",
                "preferred_gpu": "T4",
                "redirect_uri": "http://127.0.0.1:3190/oauth/callback"
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(start_resp.get("status").and_then(Value::as_u64), Some(200));
    let start_body = parse_body_json(&start_resp)?;
    let auth_url = start_body["oauth"]["auth_url"]
        .as_str()
        .ok_or("missing auth_url")?;
    let state = start_body["oauth"]["state"]
        .as_str()
        .ok_or("missing state")?;
    assert!(auth_url.contains("code_challenge_method=S256"));
    assert!(auth_url.contains("prompt=consent%20select_account"));
    assert!(auth_url.contains("mock-client-id.apps.googleusercontent.com"));

    let cb_resp = handle_request(
        &json!({
            "method": "GET",
            "path": format!("/oauth/callback?state={state}&code=mock-auth-code-123")
        }),
        &svc,
    );
    assert_eq!(cb_resp.get("status").and_then(Value::as_u64), Some(200));
    let cb_html = cb_resp
        .get("body")
        .and_then(Value::as_str)
        .ok_or("missing callback html")?;
    assert!(cb_html.contains("colab_oauth_done"));
    assert!(cb_html.contains("oauth.user@example.com"));

    verify_token_export_and_refresh(&svc, &refresh_count)
}

fn verify_token_export_and_refresh(
    svc: &ColabCronService,
    refresh_count: &AtomicUsize,
) -> Result<(), Box<dyn Error>> {
    // Missing admin header must return 401
    let unauth_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/accounts/token",
            "body": json!({ "account_id": "acct-google-1" }).to_string()
        }),
        svc,
    );
    assert_eq!(unauth_resp.get("status").and_then(Value::as_u64), Some(401));

    let token_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/accounts/token",
            "headers": { "x-admin-token": "oauth-admin-secret-77" },
            "body": json!({ "account_id": "acct-google-1" }).to_string()
        }),
        svc,
    );
    assert_eq!(token_resp.get("status").and_then(Value::as_u64), Some(200));
    let token_body = parse_body_json(&token_resp)?;
    assert_eq!(
        token_body["bundle"]["access_token"].as_str(),
        Some("ya29.initial_access_token_v1")
    );
    assert_eq!(
        token_body["bundle"]["has_refresh_token"].as_bool(),
        Some(true)
    );
    let cli_cmd = token_body["bundle"]["cli_login_cmd"]
        .as_str()
        .ok_or("missing cli_login_cmd")?;
    assert!(cli_cmd.contains("COLAB_PROFILE=") && cli_cmd.contains("oauth.user@example.com"));

    let refresh_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/accounts/refresh",
            "body": json!({ "account_id": "acct-google-1" }).to_string()
        }),
        svc,
    );
    assert_eq!(
        refresh_resp.get("status").and_then(Value::as_u64),
        Some(200)
    );
    assert_eq!(refresh_count.load(Ordering::SeqCst), 1);

    let token_after_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/accounts/token",
            "headers": { "x-admin-token": "oauth-admin-secret-77" },
            "body": json!({ "account_id": "acct-google-1" }).to_string()
        }),
        svc,
    );
    let token_after = parse_body_json(&token_after_resp)?;
    assert_eq!(
        token_after["bundle"]["access_token"].as_str(),
        Some("ya29.refreshed_access_token_v2")
    );
    Ok(())
}

#[test]
fn import_colab_cli_profiles_discovers_valid_and_skips_empty() -> Result<(), Box<dyn Error>> {
    let cli_dir = temp_dir("cli_import_profiles")?;

    let work_dir = cli_dir.join("profiles").join("work-acct");
    let empty_dir = cli_dir.join("profiles").join("empty-acct");
    std::fs::create_dir_all(&work_dir)?;
    std::fs::create_dir_all(&empty_dir)?;
    std::fs::write(
        work_dir.join("credentials.json"),
        json!({
            "email": "work.dev@example.com",
            "access_token": "ya29.cli_profile_token",
            "refresh_token": "1//cli_profile_refresh"
        })
        .to_string(),
    )?;

    let svc = build_oauth_service("cli_import_data", None, cli_dir)?;
    svc.update_config(&json!({ "admin_api_token": "cli-admin-tok" }))?;

    let import_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/accounts/import-cli",
            "body": "{}"
        }),
        &svc,
    );
    assert_eq!(import_resp.get("status").and_then(Value::as_u64), Some(200));
    let body = parse_body_json(&import_resp)?;
    assert_eq!(body["count"].as_u64(), Some(1));
    assert_eq!(body["accounts"][0]["id"].as_str(), Some("cli-work-acct"));
    assert_eq!(
        body["accounts"][0]["email"].as_str(),
        Some("work.dev@example.com")
    );

    let token_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/accounts/token",
            "headers": { "x-admin-token": "cli-admin-tok" },
            "body": json!({ "account_id": "cli-work-acct" }).to_string()
        }),
        &svc,
    );
    let token_body = parse_body_json(&token_resp)?;
    assert_eq!(
        token_body["bundle"]["access_token"].as_str(),
        Some("ya29.cli_profile_token")
    );

    Ok(())
}

#[test]
fn easy_login_auto_id_bearer_strip_and_json_credentials_paste() -> Result<(), Box<dyn Error>> {
    let cli_dir = temp_dir("easy_login_cli")?;
    let svc = build_oauth_service("easy_login_data", None, cli_dir)?;
    svc.update_config(&json!({ "admin_api_token": "easy-admin-tok" }))?;

    // 1. Pasting credentials.json with omitted id auto-derives id from email and extracts tokens
    let creds_blob = json!({
        "email": "Alice.Dev@gmail.com",
        "access_token": "Bearer ya29.pasted_from_json_1",
        "refresh_token": "1//pasted_refresh_1"
    })
    .to_string();
    let upsert_json_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/accounts/upsert",
            "body": json!({
                "access_token": creds_blob,
                "preferred_gpu": "T4"
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(
        upsert_json_resp.get("status").and_then(Value::as_u64),
        Some(200)
    );
    let body1 = parse_body_json(&upsert_json_resp)?;
    assert_eq!(body1["account"]["id"].as_str(), Some("alice.dev"));
    assert_eq!(
        body1["account"]["email"].as_str(),
        Some("Alice.Dev@gmail.com")
    );
    assert_eq!(body1["account"]["has_access_token"].as_bool(), Some(true));
    assert_eq!(body1["account"]["has_refresh_token"].as_bool(), Some(true));

    let tok1 = handle_request(
        &json!({
            "method": "POST",
            "path": "/accounts/token",
            "headers": { "x-admin-token": "easy-admin-tok" },
            "body": json!({ "account_id": "alice.dev" }).to_string()
        }),
        &svc,
    );
    let tok1_body = parse_body_json(&tok1)?;
    assert_eq!(
        tok1_body["bundle"]["access_token"].as_str(),
        Some("ya29.pasted_from_json_1")
    );

    // 2. Pasting raw "Authorization: Bearer ..." with empty id auto-generates an acct-* ID
    let upsert_bearer_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/accounts/upsert",
            "body": json!({
                "id": "",
                "access_token": "  Authorization: Bearer ya29.raw_bearer_tok  "
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(
        upsert_bearer_resp.get("status").and_then(Value::as_u64),
        Some(200)
    );
    let body2 = parse_body_json(&upsert_bearer_resp)?;
    let generated_id = body2["account"]["id"]
        .as_str()
        .ok_or("missing generated account id")?;
    assert!(generated_id.starts_with("acct-"));

    let tok2 = handle_request(
        &json!({
            "method": "POST",
            "path": "/accounts/token",
            "headers": { "x-admin-token": "easy-admin-tok" },
            "body": json!({ "account_id": generated_id }).to_string()
        }),
        &svc,
    );
    let tok2_body = parse_body_json(&tok2)?;
    assert_eq!(
        tok2_body["bundle"]["access_token"].as_str(),
        Some("ya29.raw_bearer_tok")
    );

    Ok(())
}

#[test]
fn easy_login_cli_hint_and_dashboard_ui_markers() -> Result<(), Box<dyn Error>> {
    let cli_dir = temp_dir("easy_login_ui_cli")?;
    let svc = build_oauth_service("easy_login_ui_data", None, cli_dir)?;

    // Empty cli import returns helpful hint
    let empty_import = handle_request(
        &json!({
            "method": "POST",
            "path": "/accounts/import-cli",
            "body": "{}"
        }),
        &svc,
    );
    assert_eq!(
        empty_import.get("status").and_then(Value::as_u64),
        Some(200)
    );
    let import_body = parse_body_json(&empty_import)?;
    assert_eq!(import_body["count"].as_u64(), Some(0));
    assert!(import_body["hint"]
        .as_str()
        .is_some_and(|h| h.contains("colab-cli")));

    // Dashboard HTML renders the simplified 3-mode login switcher and keeps core input IDs
    let ui_resp = handle_request(
        &json!({ "method": "GET", "path": "/ui?tab=accounts" }),
        &svc,
    );
    assert_eq!(ui_resp.get("status").and_then(Value::as_u64), Some(200));
    let html = ui_resp["body"].as_str().ok_or("missing ui html")?;
    for expected in [
        "login-mode-btn-token",
        "login-mode-btn-oauth",
        "login-mode-btn-cli",
        "pasteColabToken()",
        "oauth-link-box",
        "oauth-auth-link",
        "oauth-code-input",
        "completeOAuthCodeLogin()",
        "oauth-redirect-uri-preview",
        "acc-advanced-details",
        "acc-id",
        "acc-token",
        "oauth-cid",
    ] {
        assert!(html.contains(expected), "missing UI marker: {expected}");
    }

    Ok(())
}

#[test]
fn oauth_remote_link_and_code_exchange_auto_derives_email_id() -> Result<(), Box<dyn Error>> {
    let cli_dir = temp_dir("remote_oauth_cli")?;
    let (mock_base, _) = spawn_mock_oauth_server()?;
    let svc = build_oauth_service("remote_oauth_data", Some(&mock_base), cli_dir)?;
    svc.update_config(&json!({
        "oauth_client_id": "mock-remote-cid.apps.googleusercontent.com",
        "oauth_client_secret": "mock-remote-secret"
    }))?;

    let start_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/oauth/start",
            "body": json!({
                "flow_mode": "remote",
                "preferred_gpu": "T4"
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(start_resp.get("status").and_then(Value::as_u64), Some(200));
    let start_body = parse_body_json(&start_resp)?;
    assert_eq!(start_body["oauth"]["flow_mode"].as_str(), Some("remote"));
    let auth_url = start_body["oauth"]["auth_url"]
        .as_str()
        .ok_or("missing auth_url")?;
    let state = start_body["oauth"]["state"]
        .as_str()
        .ok_or("missing state")?;
    assert!(auth_url.contains("token_usage=remote"));
    assert!(auth_url.contains("applicationdefaultauthcode.html"));

    // Simulate pasting the full redirect URL into /oauth/exchange
    let exchange_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/oauth/exchange",
            "body": json!({
                "state": state,
                "code": format!("https://sdk.cloud.google.com/applicationdefaultauthcode.html?code=mock-remote-code-99&state={state}")
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(
        exchange_resp.get("status").and_then(Value::as_u64),
        Some(200)
    );
    let ex_body = parse_body_json(&exchange_resp)?;
    assert_eq!(ex_body["account"]["id"].as_str(), Some("oauth.user"));
    assert_eq!(
        ex_body["account"]["email"].as_str(),
        Some("oauth.user@example.com")
    );
    assert_eq!(ex_body["account"]["has_access_token"].as_bool(), Some(true));
    assert_eq!(
        ex_body["account"]["has_refresh_token"].as_bool(),
        Some(true)
    );
    Ok(())
}

#[test]
fn oauth_status_polling_tracks_pending_to_completed_for_oneclick_login(
) -> Result<(), Box<dyn Error>> {
    let cli_dir = temp_dir("oneclick_status_cli")?;
    let (mock_base, _) = spawn_mock_oauth_server()?;
    let svc = build_oauth_service("oneclick_status_data", Some(&mock_base), cli_dir)?;
    svc.update_config(&json!({
        "oauth_client_id": "mock-oneclick-cid.apps.googleusercontent.com",
        "oauth_client_secret": "mock-oneclick-secret"
    }))?;

    let start_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/oauth/start",
            "body": json!({
                "redirect_uri": "http://127.0.0.1:3190/oauth/callback",
                "preferred_gpu": "T4"
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(start_resp.get("status").and_then(Value::as_u64), Some(200));
    let start_body = parse_body_json(&start_resp)?;
    assert_eq!(start_body["oauth"]["flow_mode"].as_str(), Some("popup"));
    let auth_url = start_body["oauth"]["auth_url"]
        .as_str()
        .ok_or("missing auth_url")?;
    assert!(!auth_url.contains("token_usage=remote"));
    let state = start_body["oauth"]["state"]
        .as_str()
        .ok_or("missing state")?;

    // Before callback: status is pending
    let st_pending = handle_request(
        &json!({ "method": "GET", "path": format!("/oauth/status?state={state}") }),
        &svc,
    );
    assert_eq!(st_pending.get("status").and_then(Value::as_u64), Some(200));
    assert_eq!(
        parse_body_json(&st_pending)?["status"].as_str(),
        Some("pending")
    );

    // Complete via automatic loopback callback
    let cb_resp = handle_request(
        &json!({
            "method": "GET",
            "path": format!("/oauth/callback?state={state}&code=mock-oneclick-code")
        }),
        &svc,
    );
    assert_eq!(cb_resp.get("status").and_then(Value::as_u64), Some(200));

    // After callback: status is completed with auto-derived email ID
    let st_done = handle_request(
        &json!({ "method": "GET", "path": format!("/oauth/status?state={state}") }),
        &svc,
    );
    let done_body = parse_body_json(&st_done)?;
    assert_eq!(done_body["status"].as_str(), Some("completed"));
    assert_eq!(done_body["account_id"].as_str(), Some("oauth.user"));
    assert_eq!(done_body["email"].as_str(), Some("oauth.user@example.com"));

    // Unknown state returns not_found
    let st_unknown = handle_request(
        &json!({ "method": "GET", "path": "/oauth/status?state=nonexistent" }),
        &svc,
    );
    assert_eq!(
        parse_body_json(&st_unknown)?["status"].as_str(),
        Some("not_found")
    );
    Ok(())
}

#[test]
fn oauth_start_works_out_of_the_box_with_bundled_colab_cli_client() -> Result<(), Box<dyn Error>> {
    let cli_dir = temp_dir("bundled_oauth_cli")?;
    let svc = build_oauth_service("bundled_oauth_data", None, cli_dir)?;

    // No custom oauth_client_id configured: bundled public colab-cli client works immediately
    let cfg_resp = handle_request(&json!({ "method": "GET", "path": "/config" }), &svc);
    assert_eq!(cfg_resp.get("status").and_then(Value::as_u64), Some(200));
    let cfg_body = parse_body_json(&cfg_resp)?;
    assert_eq!(cfg_body["oauth_ready"].as_bool(), Some(true));
    assert_eq!(cfg_body["oauth_source"].as_str(), Some("colab_cli"));

    // Loopback dashboard URL -> 1-click popup mode (zero copy-paste)
    let start_loopback = handle_request(
        &json!({
            "method": "POST",
            "path": "/oauth/start",
            "body": json!({ "redirect_uri": "http://localhost:8080/custom/colab-cron/oauth/callback" }).to_string()
        }),
        &svc,
    );
    assert_eq!(
        start_loopback.get("status").and_then(Value::as_u64),
        Some(200)
    );
    let lb_body = parse_body_json(&start_loopback)?;
    assert_eq!(lb_body["oauth"]["flow_mode"].as_str(), Some("popup"));
    assert_eq!(lb_body["oauth"]["oauth_source"].as_str(), Some("colab_cli"));
    assert!(lb_body["oauth"]["auth_url"]
        .as_str()
        .is_some_and(|u| u.starts_with("https://accounts.google.com/o/oauth2/v2/auth?")));

    // Remote HTTPS dashboard URL -> remote link fallback
    let start_remote = handle_request(
        &json!({
            "method": "POST",
            "path": "/oauth/start",
            "body": json!({ "redirect_uri": "https://example.trycloudflare.com/custom/colab-cron/oauth/callback" }).to_string()
        }),
        &svc,
    );
    assert_eq!(
        start_remote.get("status").and_then(Value::as_u64),
        Some(200)
    );
    let rem_body = parse_body_json(&start_remote)?;
    assert_eq!(rem_body["oauth"]["flow_mode"].as_str(), Some("remote"));
    assert!(rem_body["oauth"]["auth_url"]
        .as_str()
        .is_some_and(|u| u.contains("token_usage=remote")));
    Ok(())
}

#[test]
fn oauth_flow_succeeds_across_separate_service_instances_sharing_storage(
) -> Result<(), Box<dyn Error>> {
    let shared_data_dir = temp_dir("cross_worker_oauth_data")?;
    let cli_dir = temp_dir("cross_worker_oauth_cli")?;
    let (mock_base, _) = spawn_mock_oauth_server()?;

    let make_worker = || -> Result<ColabCronService, Box<dyn Error>> {
        let storage = Arc::new(FileStorageAdapter::try_new(&shared_data_dir)?);
        let oauth = Arc::new(LiveOAuthAdapter::new(
            Some(format!("{mock_base}/token")),
            Some(format!("{mock_base}/userinfo")),
            Some(cli_dir.clone()),
            None,
        ));
        Ok(ColabCronService::new(
            storage,
            Arc::new(NoopDispatcher),
            Arc::new(NoopDispatcher),
            Arc::new(StaticClock(1_700_000_000)),
        )?
        .with_oauth(oauth))
    };

    // Simulate 3 separate warm stdio-stream worker processes sharing the same storage
    let worker_a = make_worker()?;
    let worker_b = make_worker()?;
    let worker_c = make_worker()?;

    // Worker A starts OAuth flow
    let start_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/oauth/start",
            "body": json!({
                "redirect_uri": "http://localhost:20129/custom/colab-cron/oauth/callback",
                "preferred_gpu": "T4"
            }).to_string()
        }),
        &worker_a,
    );
    assert_eq!(start_resp.get("status").and_then(Value::as_u64), Some(200));
    let state = parse_body_json(&start_resp)?["oauth"]["state"]
        .as_str()
        .ok_or("missing state")?
        .to_string();

    // Worker B (already booted before Worker A's start!) handles Google's /oauth/callback
    let cb_resp = handle_request(
        &json!({
            "method": "GET",
            "path": format!("/oauth/callback?state={state}&code=mock-cross-worker-code")
        }),
        &worker_b,
    );
    assert_eq!(cb_resp.get("status").and_then(Value::as_u64), Some(200));

    // Worker C (also booted earlier) sees completed status & the saved account immediately
    let st_resp = handle_request(
        &json!({ "method": "GET", "path": format!("/oauth/status?state={state}") }),
        &worker_c,
    );
    let st_body = parse_body_json(&st_resp)?;
    assert_eq!(st_body["status"].as_str(), Some("completed"));
    assert_eq!(st_body["account_id"].as_str(), Some("oauth.user"));
    assert_eq!(st_body["email"].as_str(), Some("oauth.user@example.com"));

    let list_resp = handle_request(
        &json!({ "method": "GET", "path": "/accounts/list" }),
        &worker_c,
    );
    let list_body = parse_body_json(&list_resp)?;
    assert_eq!(list_body["count"].as_u64(), Some(1));
    assert_eq!(list_body["accounts"][0]["id"].as_str(), Some("oauth.user"));
    Ok(())
}
