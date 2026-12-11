use colab_cron::domain::{MODULE_ID, PHYSICAL_TABLE_TASK, TABLE_TASK};
use colab_cron::handlers::{handle_request, handle_request_with_origin, TransportOrigin};
use colab_cron::ports::{NoopDispatcher, SystemClock};
use colab_cron::service::ColabCronService;
use colab_cron::storage::{resolve_gateway_db_path_with_env, SqliteClusterStorage};
use rusqlite::Connection;
use serde_json::{json, Value};
use std::error::Error;
use std::path::PathBuf;
use std::sync::Arc;

fn temp_dir(name: &str) -> Result<PathBuf, Box<dyn Error>> {
    let dir = std::env::temp_dir().join(format!(
        "colab_cron_tasks_{name}_{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn parse_body(resp: &Value) -> Result<Value, Box<dyn Error>> {
    let raw = resp["body"].as_str().ok_or("missing body string")?;
    Ok(serde_json::from_str(raw)?)
}

#[test]
fn gateway_db_discovery_module_tables_registration_and_legacy_migration(
) -> Result<(), Box<dyn Error>> {
    let root = temp_dir("gw_db")?;
    let mod_dir = root.join("modules").join("colab-cron");
    let gw_state = root.join(".gw_state");
    std::fs::create_dir_all(&mod_dir)?;
    std::fs::create_dir_all(&gw_state)?;

    // 1. Env var overrides match Toolcase Gateway conventions
    assert_eq!(
        resolve_gateway_db_path_with_env(&mod_dir, |k| {
            (k == "GW_MODULE_DB_PATH").then(|| "/tmp/gw_mod_cc.db".to_string())
        }),
        PathBuf::from("/tmp/gw_mod_cc.db")
    );
    assert_eq!(
        resolve_gateway_db_path_with_env(&mod_dir, |k| {
            (k == "GW_STATE_DIR").then(|| "/tmp/gw_state_cc".to_string())
        }),
        PathBuf::from("/tmp/gw_state_cc/gateway.db")
    );

    // 2. Seed legacy .state/colab-cron.db before gateway.db exists
    let legacy_db = mod_dir.join(".state/colab-cron.db");
    {
        let storage = Arc::new(SqliteClusterStorage::open(&legacy_db, &mod_dir)?);
        let noop = Arc::new(NoopDispatcher);
        let svc =
            ColabCronService::new(storage, Arc::clone(&noop) as _, noop, Arc::new(SystemClock))?;
        let resp = handle_request(
            &json!({
                "method": "POST",
                "path": "/custom/colab-cron/tasks/create",
                "body": json!({
                    "title": "Migrated GPU Task",
                    "command": "nvidia-smi"
                }).to_string()
            }),
            &svc,
        );
        assert_eq!(resp["status"], 200);
    }

    // 3. Create ancestor .gw_state/gateway.db and verify auto-discovery, migration & module_tables
    let gw_db = gw_state.join("gateway.db");
    let _ = Connection::open(&gw_db)?;
    assert_eq!(resolve_gateway_db_path_with_env(&mod_dir, |_| None), gw_db);

    let storage = Arc::new(SqliteClusterStorage::open(&gw_db, &mod_dir)?);
    let noop = Arc::new(NoopDispatcher);
    let svc = ColabCronService::new(storage, Arc::clone(&noop) as _, noop, Arc::new(SystemClock))?;
    assert_eq!(svc.count_tasks()?, 1);

    // Trigger a save to sync migrated tasks into mod_colab_cron__task
    let created = handle_request(
        &json!({
            "method": "POST",
            "path": "/tasks",
            "body": json!({
                "title": "Second Task",
                "prompt": "python3 -V",
                "required_gpu": "T4"
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(created["status"], 200);

    let conn = Connection::open(&gw_db)?;
    let phys: String = conn.query_row(
        "SELECT physical_table FROM module_tables WHERE module_id = ?1 AND table_name = ?2",
        rusqlite::params![MODULE_ID, TABLE_TASK],
        |r| r.get(0),
    )?;
    assert_eq!(phys, PHYSICAL_TABLE_TASK);

    let count_in_sql: i64 = conn.query_row(
        &format!("SELECT COUNT(*) FROM \"{PHYSICAL_TABLE_TASK}\""),
        [],
        |r| r.get(0),
    )?;
    assert_eq!(count_in_sql, 2);

    let _ = std::fs::remove_dir_all(&root);
    Ok(())
}

fn setup_worker_and_secret(svc: &ColabCronService) {
    let w = json!({
        "id": "colab-t4-1", "name": "Colab T4 Primary", "gpu_type": "T4", "labels": ["colab", "gpu", "t4"]
    });
    assert_eq!(
        handle_request(
            &json!({ "method": "POST", "path": "/custom/colab-cron/workers/register", "body": w.to_string() }),
            svc
        )["status"],
        200
    );
    let sec = json!({ "name": "API_SECRET", "value": "tok_super_secret_777" });
    assert_eq!(
        handle_request(
            &json!({ "method": "POST", "path": "/secrets/set", "body": sec.to_string() }),
            svc
        )["status"],
        200
    );
}

#[test]
fn colab_task_lifecycle_worker_execution_secret_redaction_cancel_and_persistence(
) -> Result<(), Box<dyn Error>> {
    let dir = temp_dir("task_exec")?;
    let db_path = dir.join("gateway.db");
    let storage = Arc::new(SqliteClusterStorage::open(&db_path, &dir)?);
    let noop = Arc::new(NoopDispatcher);
    let svc = ColabCronService::new(storage, Arc::clone(&noop) as _, noop, Arc::new(SystemClock))?;

    setup_worker_and_secret(&svc);

    // 1. Create & immediately run an ad-hoc T4 GPU task
    let create_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/custom/colab-cron/tasks/create",
            "body": json!({
                "title": "PyTorch CUDA Check",
                "command": "python3 -c 'import torch; print(torch.cuda.is_available())'",
                "required_gpu": "T4",
                "run_immediately": true
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(create_resp["status"], 200);
    let created = parse_body(&create_resp)?;
    let task_id = created["id"].as_str().ok_or("missing task id")?.to_string();
    let run_id = created["run_id"]
        .as_str()
        .ok_or("missing run_id")?
        .to_string();
    assert_eq!(created["status"], "running");

    // 2. Colab worker polls the job -> task automatically binds worker_id = colab-t4-1
    let poll_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/jobs/poll",
            "body": json!({ "worker_id": "colab-t4-1" }).to_string()
        }),
        &svc,
    );
    assert_eq!(poll_resp["status"], 200);
    let poll_body = parse_body(&poll_resp)?;
    let exec_id = poll_body["job"]["exec_id"]
        .as_str()
        .ok_or("expected dispatched job")?
        .to_string();

    let mid_task = svc.get_task(&task_id)?;
    assert_eq!(
        mid_task
            .worker_id
            .as_ref()
            .map(colab_cron::WorkerId::as_str),
        Some("colab-t4-1")
    );

    let log_payload = json!({
        "run_id": run_id, "exec_id": exec_id, "worker_id": "colab-t4-1",
        "lines": ["Using API_SECRET=tok_super_secret_777", "CUDA: True"]
    });
    assert_eq!(
        handle_request(
            &json!({ "method": "POST", "path": "/jobs/log", "body": log_payload.to_string() }),
            &svc
        )["status"],
        200
    );

    let fin_payload = json!({
        "run_id": run_id, "exec_id": exec_id, "worker_id": "colab-t4-1",
        "succeeded": true, "exit_code": 0, "logs": ["Benchmark finished OK"]
    });
    assert_eq!(
        handle_request(
            &json!({ "method": "POST", "path": "/jobs/complete", "body": fin_payload.to_string() }),
            &svc
        )["status"],
        200
    );

    let done_resp = handle_request(
        &json!({ "method": "GET", "path": format!("/modules/colab-cron/tasks/{task_id}") }),
        &svc,
    );
    assert_eq!(done_resp["status"], 200);
    let done = parse_body(&done_resp)?;
    assert_eq!(done["status"], "completed");
    let out_txt = done["result_text"].as_str().unwrap_or("");
    assert!(out_txt.contains("CUDA: True"));
    assert!(out_txt.contains("Benchmark finished OK"));
    assert!(out_txt.contains("***REDACTED***"));
    assert!(!out_txt.contains("tok_super_secret_777"));

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn colab_task_cancellation_releases_worker_slot_and_persists() -> Result<(), Box<dyn Error>> {
    let dir = temp_dir("task_cancel")?;
    let db_path = dir.join("gateway.db");
    let storage = Arc::new(SqliteClusterStorage::open(&db_path, &dir)?);
    let noop = Arc::new(NoopDispatcher);
    let svc = ColabCronService::new(storage, Arc::clone(&noop) as _, noop, Arc::new(SystemClock))?;

    setup_worker_and_secret(&svc);

    // Create a task, run it, claim it on worker, then cancel task -> releases worker slot!
    let t2 = parse_body(&handle_request(
        &json!({
            "method": "POST",
            "path": "/tasks/create",
            "body": json!({ "command": "sleep 300", "run_immediately": true }).to_string()
        }),
        &svc,
    ))?;
    let t2_id = t2["id"].as_str().ok_or("t2 id")?;
    let _ = svc.poll_next_job("colab-t4-1", None)?;
    assert_eq!(svc.list_workers()?[0].active_jobs, 1);

    let cancel_resp = handle_request(
        &json!({ "method": "POST", "path": format!("/tasks/{t2_id}/cancel") }),
        &svc,
    );
    assert_eq!(cancel_resp["status"], 200);
    assert_eq!(parse_body(&cancel_resp)?["status"], "cancelled");
    assert_eq!(
        svc.list_workers()?[0].active_jobs,
        0,
        "cancelling active task must release worker slot"
    );

    // 6. Reopen SqliteClusterStorage and verify tasks persisted in mod_colab_cron__task
    let storage2 = Arc::new(SqliteClusterStorage::open(&db_path, &dir)?);
    let noop2 = Arc::new(NoopDispatcher);
    let svc2 = ColabCronService::new(
        storage2,
        Arc::clone(&noop2) as _,
        noop2,
        Arc::new(SystemClock),
    )?;
    assert_eq!(svc2.list_tasks(Some("cancelled"), 10)?.len(), 1);

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn ui_tabs_iframe_headers_direct_http_auth_and_mcp_task_tools() -> Result<(), Box<dyn Error>> {
    let dir = temp_dir("ui_mcp")?;
    let db_path = dir.join("gateway.db");
    let storage = Arc::new(SqliteClusterStorage::open(&db_path, &dir)?);
    let noop = Arc::new(NoopDispatcher);
    let svc = ColabCronService::new(storage, Arc::clone(&noop) as _, noop, Arc::new(SystemClock))?;

    // 1. GatewayStdio GET /modules/colab-cron/config with Accept: text/html returns tabbed UI HTML
    let cfg_html = handle_request(
        &json!({
            "method": "GET",
            "path": "/modules/colab-cron/config",
            "headers": { "accept": "text/html,application/xhtml+xml" }
        }),
        &svc,
    );
    assert_eq!(cfg_html["status"], 200);
    assert_eq!(cfg_html["headers"]["x-frame-options"], "SAMEORIGIN");
    assert!(cfg_html["headers"]["content-security-policy"]
        .as_str()
        .is_some_and(|csp| csp.contains("frame-ancestors 'self'")));
    assert!(cfg_html["body"]
        .as_str()
        .is_some_and(|b| b.contains("mod_colab_cron__task") && b.contains("tab-btn-tasks")));

    // 2. DirectHttp GET /ui renders static shell (200), while DirectHttp GET /tasks fails closed (401)
    let direct_ui = handle_request_with_origin(
        &json!({ "method": "GET", "path": "/ui" }),
        &svc,
        TransportOrigin::DirectHttp,
    );
    assert_eq!(direct_ui["status"], 200);

    let direct_tasks_unauth = handle_request_with_origin(
        &json!({ "method": "GET", "path": "/tasks" }),
        &svc,
        TransportOrigin::DirectHttp,
    );
    assert_eq!(direct_tasks_unauth["status"], 401);

    // 3. MCP JSON-RPC notification returns 202 empty, and MCP task CRUD tools work
    let notif = handle_request(
        &json!({
            "method": "POST",
            "path": "/mcp",
            "body": json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }).to_string()
        }),
        &svc,
    );
    assert_eq!(notif["status"], 202);
    assert_eq!(notif["body"], "");

    let mcp_create = handle_request(
        &json!({
            "method": "POST",
            "path": "/tools/call",
            "body": json!({
                "name": "colab-cron__create_task",
                "arguments": {
                    "title": "MCP GPU Task",
                    "command": "nvidia-smi -L",
                    "required_gpu": "A100"
                }
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(mcp_create["status"], 200);
    let mcp_txt = parse_body(&mcp_create)?["content"][0]["text"]
        .as_str()
        .ok_or("mcp text")?
        .to_string();
    let created_task: Value = serde_json::from_str(&mcp_txt)?;
    let tid = created_task["id"].as_str().ok_or("tid")?;
    assert_eq!(created_task["required_gpu"], "A100");

    let mcp_del = handle_request(
        &json!({
            "method": "POST",
            "path": "/tools/call",
            "body": json!({
                "name": "colab-cron__delete_task",
                "arguments": { "id": tid }
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(mcp_del["status"], 200);
    assert_eq!(svc.count_tasks()?, 0);

    // 4. Manifest contract verification
    let manifest_raw =
        std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("module.json"))?;
    let manifest: Value = serde_json::from_str(&manifest_raw)?;
    assert_eq!(manifest["version"], env!("CARGO_PKG_VERSION"));
    assert!(manifest["capabilities"]
        .as_array()
        .is_some_and(|c| c.iter().any(|v| v == "tasks")));
    assert!(manifest["database"]["tables"]
        .as_array()
        .is_some_and(|t| t.iter().any(|tbl| tbl["name"] == "task")));

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
