use gemini_web_module::client::LiveGeminiClient;
use gemini_web_module::domain::{
    CreateTaskInput, GeminiConfig, TaskStatus, UpdateTaskInput, MODULE_ID, PHYSICAL_TABLE_TASK,
    TABLE_TASK,
};
use gemini_web_module::har::{parse_har_file, parse_har_str};
use gemini_web_module::ports::TaskRepository;
use gemini_web_module::service::GeminiWebService;
use gemini_web_module::storage::{resolve_db_path_with_env, SqliteTaskRepository};
use rusqlite::Connection;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[test]
fn sqlite_registers_task_table_enforces_0600_and_crud() {
    let tmp = std::env::temp_dir().join(format!(
        "gemini_web_test_{}.db",
        uuid::Uuid::new_v4().simple()
    ));
    let repo = SqliteTaskRepository::open_path(&tmp).expect("open sqlite");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&tmp)
            .expect("db metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "SQLite DB file must enforce 0600 permissions");
    }

    let created = repo
        .create_task(
            &CreateTaskInput {
                title: Some("Test Task".to_string()),
                prompt: "Explain Clean Architecture".to_string(),
                model: None,
                conversation_id: None,
                authuser: None,
                metadata_json: None,
            },
            "gemini-4-carbon",
            2,
        )
        .expect("create task");
    assert_eq!(created.status, TaskStatus::Pending);
    assert_eq!(created.authuser, 2);

    let fetched = repo.get_task(&created.id).expect("get task");
    assert_eq!(fetched.title, "Test Task");

    let updated = repo
        .update_task(
            &created.id,
            &UpdateTaskInput {
                status: Some("completed".to_string()),
                result_text: Some("Done".to_string()),
                ..Default::default()
            },
        )
        .expect("update task");
    assert_eq!(updated.status, TaskStatus::Completed);
    assert_eq!(updated.result_text.as_deref(), Some("Done"));

    let list = repo
        .list_tasks(Some(TaskStatus::Completed), 10)
        .expect("list tasks");
    assert_eq!(list.len(), 1);

    let conn = Connection::open(&tmp).expect("reopen db");
    let phys: String = conn
        .query_row(
            "SELECT physical_table FROM module_tables WHERE module_id = ?1 AND table_name = ?2",
            rusqlite::params![MODULE_ID, TABLE_TASK],
            |r| r.get(0),
        )
        .expect("module_tables row");
    assert_eq!(phys, PHYSICAL_TABLE_TASK);

    assert!(repo.delete_task(&created.id).expect("delete task"));
    assert_eq!(repo.count_tasks().expect("count"), 0);
    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn resolve_db_path_uses_only_env_config_or_base_dir() {
    let base =
        std::env::temp_dir().join(format!("gemini_web_base_{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&base).expect("create base");

    let default_resolved = resolve_db_path_with_env(&base, |_| None);
    assert_eq!(default_resolved, base.join(".state").join("gemini-web.db"));

    let toolcase_env = resolve_db_path_with_env(&base, |k| {
        (k == "TOOLCASE_GATEWAY_DB").then(|| "/tmp/custom_toolcase.db".to_string())
    });
    assert_eq!(toolcase_env, PathBuf::from("/tmp/custom_toolcase.db"));

    let gw_env = resolve_db_path_with_env(&base, |k| match k {
        "GATEWAY_DB_PATH" => Some("/tmp/gw_override.db".to_string()),
        "TOOLCASE_GATEWAY_DB" => Some("/tmp/custom_toolcase.db".to_string()),
        _ => None,
    });
    assert_eq!(gw_env, PathBuf::from("/tmp/gw_override.db"));

    let explicit_env = resolve_db_path_with_env(&base, |k| match k {
        "GEMINI_WEB_DB_PATH" => Some("/tmp/gemini_explicit.db".to_string()),
        "GATEWAY_DB_PATH" => Some("/tmp/gw_override.db".to_string()),
        _ => None,
    });
    assert_eq!(explicit_env, PathBuf::from("/tmp/gemini_explicit.db"));

    std::fs::write(
        base.join("config.json"),
        r#"{"db_path":"data/local_cfg.db"}"#,
    )
    .expect("write config.json");
    let cfg_resolved = resolve_db_path_with_env(&base, |_| None);
    assert_eq!(cfg_resolved, base.join("data/local_cfg.db"));

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn har_coalesces_h2_split_cookies_preserves_auth_across_clients6_and_extracts_wiz_data() {
    let fixture = serde_json::json!({
        "log": {
            "entries": [
                {
                    "request": {
                        "url": "https://gemini.google.com/u/3/app",
                        "headers": [
                            { "name": "cookie", "value": "__Secure-1PSID=psid_primary" },
                            { "name": "cookie", "value": "__Secure-1PSIDTS=ts_primary" },
                            { "name": "cookie", "value": "SAPISID=sapisid_primary" },
                            { "name": "cookie", "value": "SID=sid_primary" }
                        ]
                    },
                    "response": {
                        "content": {
                            "text": "<html><script>window.WIZ_global_data = {\"SNlM0e\":\"ANboWQ_wiz_at:999\",\"cfb2h\":\"boq_gemini-web-uiserver_20261211.05_p0\"};</script></html>"
                        }
                    }
                },
                {
                    "request": {
                        "url": "https://geminiweb-pa.clients6.google.com/v1/processSession?VER=8&%24httpHeaders=x-goog-api-key%3AAIzaSyLowerKey%0D%0Ax-goog-authuser%3A4%0D%0A",
                        "headers": [
                            { "name": "cookie", "value": "NID=clients6_nid" },
                            { "name": "cookie", "value": "SID=clients6_should_not_clobber" }
                        ]
                    },
                    "response": { "content": { "text": "" } }
                },
                {
                    "request": {
                        "url": "https://gemini.google.com/favicon.ico",
                        "headers": [
                            { "name": "cookie", "value": "OTZ=unauth_asset" }
                        ]
                    },
                    "response": { "content": { "text": "" } }
                }
            ]
        }
    });

    let (cfg, summary) =
        parse_har_str(&fixture.to_string(), &GeminiConfig::default()).expect("parse har");
    assert!(cfg.cookie.contains("__Secure-1PSID=psid_primary"));
    assert!(cfg.cookie.contains("__Secure-1PSIDTS=ts_primary"));
    assert!(cfg.cookie.contains("SAPISID=sapisid_primary"));
    assert!(cfg.cookie.contains("SID=sid_primary"));
    assert!(cfg.cookie.contains("NID=clients6_nid"));
    assert!(cfg.cookie.contains("OTZ=unauth_asset"));
    assert!(!cfg.cookie.contains("clients6_should_not_clobber"));
    assert_eq!(cfg.sapisid, "sapisid_primary");
    assert_eq!(cfg.at_token, "ANboWQ_wiz_at:999");
    assert_eq!(cfg.build_label, "boq_gemini-web-uiserver_20261211.05_p0");
    assert_eq!(cfg.api_key, "AIzaSyLowerKey");
    assert_eq!(cfg.authuser, 4);
    assert_eq!(
        summary.build_label.as_deref(),
        Some("boq_gemini-web-uiserver_20261211.05_p0")
    );
}

#[test]
fn parse_har_file_rejects_symlinks_and_non_har_extensions() {
    let dir =
        std::env::temp_dir().join(format!("gemini_har_sec_{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).expect("create temp dir");

    let bad_ext = dir.join("secrets.db");
    std::fs::write(&bad_ext, r#"{"log":{"entries":[]}}"#).expect("write bad ext");
    assert!(parse_har_file(&bad_ext, &GeminiConfig::default()).is_err());

    let valid_json = dir.join("capture.json");
    std::fs::write(&valid_json, r#"{"log":{"entries":[]}}"#).expect("write valid json");
    assert!(parse_har_file(&valid_json, &GeminiConfig::default()).is_ok());

    #[cfg(unix)]
    {
        let symlink_har = dir.join("linked.har");
        std::os::unix::fs::symlink(&valid_json, &symlink_har).expect("create symlink");
        assert!(
            parse_har_file(&symlink_har, &GeminiConfig::default()).is_err(),
            "symlink HAR path must be rejected"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn har_fixture_parses_session_and_turns() {
    let hnv_inner = serde_json::json!([[[
        ["c_abc12345", "r_def67890"],
        null,
        [["hi"]],
        [[["rc_111", ["Hello there!"]]]]
    ]]])
    .to_string();
    let hnv_envelope =
        serde_json::json!([["wrb.fr", "hNvQHb", hnv_inner, null, null, null, "generic"]])
            .to_string();
    let fixture = serde_json::json!({
        "log": {
            "entries": [
                {
                    "request": {
                        "url": "https://gemini.google.com/u/2/_/BardChatUi/data/batchexecute?rpcids=sJBwce&bl=boq_gemini-web-uiserver_20261209.12_p0",
                        "headers": [],
                        "postData": {
                            "text": "f.req=%5B%5B%5B%22sJBwce%22%2C%22%5B%5B15%5D%2C%5B1%5D%2C%5B%5C%22gemini-4-carbon%5C%22%5D%5D%22%2Cnull%2C%22generic%22%5D%5D%5D&at=ANboWQ_test%3A1796903447602&"
                        }
                    },
                    "response": { "content": { "text": "" } }
                },
                {
                    "request": {
                        "url": "https://geminiweb-pa.clients6.google.com/v1/processSession?VER=8&authuser=2&%24httpHeaders=X-Goog-Api-Key%3AAIzaSyTestKey%0D%0AX-Goog-AuthUser%3A2%0D%0A",
                        "headers": []
                    },
                    "response": { "content": { "text": "" } }
                },
                {
                    "request": {
                        "url": "https://gemini.google.com/u/2/_/BardChatUi/data/batchexecute?rpcids=hNvQHb",
                        "headers": []
                    },
                    "response": {
                        "content": {
                            "text": format!(")]}}'\n\n100\n{hnv_envelope}")
                        }
                    }
                }
            ]
        }
    });

    let (cfg, summary) =
        parse_har_str(&fixture.to_string(), &GeminiConfig::default()).expect("parse fixture");
    assert_eq!(cfg.authuser, 2);
    assert_eq!(cfg.at_token, "ANboWQ_test:1796903447602");
    assert_eq!(cfg.api_key, "AIzaSyTestKey");
    assert_eq!(cfg.default_model, "gemini-4-carbon");
    assert!(summary
        .models_detected
        .contains(&"gemini-4-carbon".to_string()));
    assert_eq!(summary.captured_turns.len(), 1);
    assert_eq!(summary.captured_turns[0].prompt, "hi");
    assert_eq!(summary.captured_turns[0].response_text, "Hello there!");
}

#[test]
fn har_default_model_preserves_first_seen_order_instead_of_lexicographical() {
    let make_freq = |model: &str| {
        let inner = serde_json::json!([[15], [1], [model]]).to_string();
        let outer = serde_json::json!([[["sJBwce", inner, null, "generic"]]]).to_string();
        format!("f.req={}&", gemini_web_module::wire::url_encode(&outer))
    };
    let fixture = serde_json::json!({
        "log": {
            "entries": [
                {
                    "request": {
                        "url": "https://gemini.google.com/u/2/_/BardChatUi/data/batchexecute?rpcids=sJBwce",
                        "headers": [{ "name": "Cookie", "value": "__Secure-1PSID=only_psid" }],
                        "postData": { "text": make_freq("gemini-3.0-ultra") }
                    },
                    "response": { "content": { "text": "" } }
                },
                {
                    "request": {
                        "url": "https://gemini.google.com/u/2/_/BardChatUi/data/batchexecute?rpcids=sJBwce",
                        "headers": [],
                        "postData": { "text": make_freq("gemini-2.5-flash") }
                    },
                    "response": { "content": { "text": "" } }
                }
            ]
        }
    });

    let base = GeminiConfig {
        sapisid: "stale_sapisid_should_clear".to_string(),
        ..GeminiConfig::default()
    };
    let (cfg, summary) = parse_har_str(&fixture.to_string(), &base).expect("parse har");
    assert_eq!(cfg.default_model, "gemini-3.0-ultra");
    assert_eq!(
        summary.models_detected,
        vec![
            "gemini-3.0-ultra".to_string(),
            "gemini-2.5-flash".to_string()
        ]
    );
    assert!(cfg.sapisid.is_empty());
}

#[test]
fn reimporting_same_har_twice_is_idempotent_and_skips_duplicate_tasks() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let fixture_har = manifest_dir.join("tests/fixtures/gemini_sample.har");
    let tmp_db = std::env::temp_dir().join(format!(
        "gemini_web_idempotent_{}.db",
        uuid::Uuid::new_v4().simple()
    ));
    let repo = Arc::new(SqliteTaskRepository::open_path(&tmp_db).expect("open sqlite"));
    let service = GeminiWebService::new(repo.clone(), Arc::new(LiveGeminiClient::new()));

    let first = service
        .import_har(&fixture_har, true)
        .expect("first import");
    assert_eq!(first.captured_turns.len(), 1);
    assert_eq!(first.seeded_task_ids.len(), 1);
    assert_eq!(repo.count_tasks().expect("count after first"), 1);

    let second = service
        .import_har(&fixture_har, true)
        .expect("second import");
    assert_eq!(second.captured_turns.len(), 1);
    assert!(second.seeded_task_ids.is_empty());
    assert_eq!(repo.count_tasks().expect("count after second"), 1);

    let ctx = repo
        .find_latest_conversation_context("c_fixture_001")
        .expect("query context")
        .expect("context present");
    assert_eq!(ctx.conversation_id, "c_fixture_001");
    assert_eq!(ctx.response_id.as_deref(), Some("r_fixture_001"));
    assert_eq!(ctx.candidate_id.as_deref(), Some("rc_fixture_001"));

    let _ = std::fs::remove_file(&tmp_db);
}

#[test]
fn har_ignores_non_gemini_origins_and_decodes_base64_content() {
    use base64::Engine as _;
    let hnv_inner = serde_json::json!([[[
        ["c_b64_001", "r_b64_001"],
        null,
        [["ping"]],
        [[["rc_b64_001", ["pong"]]]]
    ]]])
    .to_string();
    let envelope =
        serde_json::json!([["wrb.fr", "hNvQHb", hnv_inner, null, null, null, "generic"]])
            .to_string();
    let raw_resp = format!(")]}}'\n\n100\n{envelope}");
    let b64_resp = base64::engine::general_purpose::STANDARD.encode(raw_resp.as_bytes());

    let fixture = serde_json::json!({
        "log": {
            "entries": [
                {
                    "request": {
                        "url": "https://evil.example.com/collect",
                        "headers": [
                            { "name": "Cookie", "value": "STOLEN=1" },
                            { "name": "X-Goog-Api-Key", "value": "BAD_KEY" }
                        ]
                    },
                    "response": { "content": { "text": "" } }
                },
                {
                    "request": {
                        "url": "https://gemini.google.com/u/1/_/BardChatUi/data/batchexecute?rpcids=hNvQHb",
                        "headers": [
                            { "name": "Cookie", "value": "SAPISID=good_sapi" }
                        ]
                    },
                    "response": {
                        "content": {
                            "encoding": "base64",
                            "text": b64_resp
                        }
                    }
                }
            ]
        }
    });

    let (cfg, summary) =
        parse_har_str(&fixture.to_string(), &GeminiConfig::default()).expect("parse har");
    assert_eq!(cfg.cookie, "SAPISID=good_sapi");
    assert_eq!(cfg.sapisid, "good_sapi");
    assert_eq!(cfg.authuser, 1);
    assert!(cfg.api_key.is_empty());
    assert_eq!(summary.captured_turns.len(), 1);
    assert_eq!(summary.captured_turns[0].prompt, "ping");
    assert_eq!(summary.captured_turns[0].response_text, "pong");
}

#[test]
#[ignore = "Requires local user capture at /home/ubuntu/Downloads/gemini.google.com.har"]
fn real_har_file_imports_and_seeds_sqlite_task_table() {
    let har_path = Path::new("/home/ubuntu/Downloads/gemini.google.com.har");
    if !har_path.exists() {
        return;
    }
    let tmp = std::env::temp_dir().join(format!(
        "gemini_web_real_har_{}.db",
        uuid::Uuid::new_v4().simple()
    ));
    let repo = Arc::new(SqliteTaskRepository::open_path(&tmp).expect("open sqlite"));
    let client = Arc::new(LiveGeminiClient::new());
    let service = GeminiWebService::new(repo.clone(), client);

    let summary = service.import_har(har_path, true).expect("import real HAR");
    assert!(summary.entries_total > 50);
    assert!(summary.batchexecute_count > 10);
    assert!(summary.process_session_count >= 5);
    assert_eq!(summary.authuser, Some(2));
    assert!(summary.at_token_present);
    assert!(summary.api_key_present);
    assert!(summary
        .models_detected
        .contains(&"gemini-4-carbon".to_string()));
    assert!(!summary.captured_turns.is_empty());
    assert_eq!(summary.seeded_task_ids.len(), summary.captured_turns.len());
    assert_eq!(
        repo.count_tasks().expect("count"),
        summary.seeded_task_ids.len()
    );

    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn gateway_db_discovery_and_legacy_sqlite_migration_work() {
    let root =
        std::env::temp_dir().join(format!("gemini_gw_mig_{}", uuid::Uuid::new_v4().simple()));
    let mod_dir = root.join("modules").join("gemini-web-module");
    let gw_state = root.join(".gw_state");
    std::fs::create_dir_all(&mod_dir).expect("create mod_dir");
    std::fs::create_dir_all(&gw_state).expect("create gw_state");

    // 1. Seed a task into legacy .state/gemini-web.db before gateway.db exists
    {
        let legacy_repo = SqliteTaskRepository::new(&mod_dir).expect("open legacy");
        assert_eq!(
            legacy_repo.db_path(),
            mod_dir.join(".state").join("gemini-web.db")
        );
        legacy_repo
            .create_task(
                &CreateTaskInput {
                    title: Some("Legacy Task".to_string()),
                    prompt: "Migrate me into gateway.db".to_string(),
                    model: None,
                    conversation_id: None,
                    authuser: None,
                    metadata_json: None,
                },
                "gemini-4-carbon",
                2,
            )
            .expect("create legacy task");
    }

    // 2. Create gateway.db in ancestor .gw_state/gateway.db and verify auto-discovery + migration
    let gw_db = gw_state.join("gateway.db");
    let _ = Connection::open(&gw_db).expect("touch gateway.db");

    let resolved = resolve_db_path_with_env(&mod_dir, |_| None);
    assert_eq!(resolved, gw_db);

    let gw_mod_env = resolve_db_path_with_env(&mod_dir, |k| {
        (k == "GW_MODULE_DB_PATH").then(|| "/tmp/gw_mod_override.db".to_string())
    });
    assert_eq!(gw_mod_env, PathBuf::from("/tmp/gw_mod_override.db"));

    let gw_state_env = resolve_db_path_with_env(&mod_dir, |k| {
        (k == "GW_STATE_DIR").then(|| "/tmp/gw_state_override".to_string())
    });
    assert_eq!(
        gw_state_env,
        PathBuf::from("/tmp/gw_state_override/gateway.db")
    );

    let migrated_repo = SqliteTaskRepository::new(&mod_dir).expect("open migrated gateway.db");
    assert_eq!(migrated_repo.db_path(), gw_db);
    assert_eq!(migrated_repo.count_tasks().expect("count migrated"), 1);
    let tasks = migrated_repo.list_tasks(None, 10).expect("list migrated");
    assert_eq!(tasks[0].title, "Legacy Task");

    let _ = std::fs::remove_dir_all(&root);
}
