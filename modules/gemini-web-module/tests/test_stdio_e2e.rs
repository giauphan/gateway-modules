use serde_json::{json, Value};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

#[test]
fn stdio_binary_e2e_har_import_task_crud_mcp_and_bounded_stdin() {
    let bin = env!("CARGO_BIN_EXE_gemini-web-module");
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let fixture_har = manifest_dir.join("tests/fixtures/gemini_sample.har");
    assert!(fixture_har.exists(), "missing fixture HAR");

    let tmp_db = std::env::temp_dir().join(format!(
        "gemini_web_e2e_{}.db",
        uuid::Uuid::new_v4().simple()
    ));

    let requests = [
        json!({ "method": "GET", "path": "/custom/gemini-web/health" }),
        json!({
            "method": "POST",
            "path": "/custom/gemini-web/har/import",
            "body": json!({
                "har_path": fixture_har.to_string_lossy(),
                "seed_tasks": true
            }).to_string()
        }),
        json!({
            "method": "POST",
            "path": "/custom/gemini-web/har/import",
            "body": json!({
                "har_path": fixture_har.to_string_lossy(),
                "seed_tasks": true
            }).to_string()
        }),
        json!({ "method": "GET", "path": "/custom/gemini-web/tasks" }),
        json!({
            "method": "POST",
            "path": "/custom/gemini-web/tasks/create",
            "body": json!({
                "title": "E2E Task",
                "prompt": "Check CI pipeline"
            }).to_string()
        }),
        json!({
            "method": "POST",
            "path": "/custom/gemini-web/mcp",
            "body": json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized"
            }).to_string()
        }),
        json!({
            "method": "POST",
            "path": "/custom/gemini-web/mcp",
            "body": json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/list"
            }).to_string()
        }),
    ];

    let mut child = Command::new(bin)
        .env("GEMINI_WEB_DB_PATH", &tmp_db)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn gemini-web-module");

    {
        let mut stdin = child.stdin.take().expect("stdin");
        for req in &requests {
            writeln!(stdin, "{req}").expect("write request");
        }
        // Oversized (> 32 MiB) line must return 413 without OOM or crashing subsequent lines
        let oversized = vec![b'x'; 32 * 1024 * 1024 + 128];
        stdin.write_all(&oversized).expect("write oversized");
        stdin.write_all(b"\n").expect("write newline");
        writeln!(
            stdin,
            "{}",
            json!({ "method": "GET", "path": "/custom/gemini-web/health" })
        )
        .expect("write post-oversize health");
    }

    let output = child.wait_with_output().expect("wait child");
    assert!(
        output.status.success(),
        "process exited with {:?}",
        output.status
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<Value> = stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid JSON line"))
        .collect();
    assert_eq!(lines.len(), requests.len() + 2);

    // 1. /health
    assert_eq!(lines[0]["status"], 200);
    let health_body: Value = serde_json::from_str(lines[0]["body"].as_str().unwrap()).unwrap();
    assert_eq!(health_body["status"], "healthy");
    assert_eq!(health_body["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(health_body["table"], "mod_gemini_web_module__task");

    // 2. First /har/import seeds 1 task
    assert_eq!(lines[1]["status"], 200);
    let har_body: Value = serde_json::from_str(lines[1]["body"].as_str().unwrap()).unwrap();
    assert_eq!(har_body["authuser"], 2);
    assert_eq!(har_body["cookie_present"], true);
    assert_eq!(har_body["at_token_present"], true);
    assert_eq!(har_body["api_key_present"], true);
    assert_eq!(har_body["seeded_task_ids"].as_array().unwrap().len(), 1);

    // 3. Second /har/import is idempotent (0 new duplicate tasks)
    assert_eq!(lines[2]["status"], 200);
    let har_body_2: Value = serde_json::from_str(lines[2]["body"].as_str().unwrap()).unwrap();
    assert!(har_body_2["seeded_task_ids"].as_array().unwrap().is_empty());

    // 4. /tasks still has exactly 1 task
    assert_eq!(lines[3]["status"], 200);
    let tasks_body: Value = serde_json::from_str(lines[3]["body"].as_str().unwrap()).unwrap();
    assert_eq!(tasks_body["count"], 1);
    assert_eq!(tasks_body["tasks"][0]["title"], "Fixture Greeting");
    assert_eq!(tasks_body["tasks"][0]["result_text"], "Hello from fixture!");

    // 5. /tasks/create
    assert_eq!(lines[4]["status"], 200);
    let create_body: Value = serde_json::from_str(lines[4]["body"].as_str().unwrap()).unwrap();
    assert_eq!(create_body["status"], "pending");
    assert_eq!(create_body["authuser"], 2);

    // 6. MCP notifications/initialized without id -> 202 empty body
    assert_eq!(lines[5]["status"], 202);
    assert_eq!(lines[5]["body"], "");

    // 7. MCP tools/list
    assert_eq!(lines[6]["status"], 200);
    let mcp_body: Value = serde_json::from_str(lines[6]["body"].as_str().unwrap()).unwrap();
    assert!(mcp_body["result"]["tools"].as_array().unwrap().len() >= 10);

    // 8. Oversized line -> 413, followed by healthy 200
    assert_eq!(lines[7]["status"], 413);
    assert_eq!(lines[8]["status"], 200);

    let _ = std::fs::remove_file(&tmp_db);
}

#[test]
fn stdio_binary_accepts_large_raw_har_over_8mib_without_413() {
    let bin = env!("CARGO_BIN_EXE_gemini-web-module");
    let tmp_db = std::env::temp_dir().join(format!(
        "gemini_web_large_har_{}.db",
        uuid::Uuid::new_v4().simple()
    ));

    // Simulate a real ~9 MiB Chrome DevTools HAR upload via Gateway dropzone
    let filler_blob = "A".repeat(8 * 1024 * 1024 + 512 * 1024);
    let large_har = json!({
        "log": {
            "entries": [
                {
                    "request": {
                        "url": "https://www.gstatic.com/large_bundle.js",
                        "headers": []
                    },
                    "response": {
                        "status": 200,
                        "content": { "text": filler_blob }
                    }
                },
                {
                    "request": {
                        "url": "https://gemini.google.com/_/BardChatUi/data/batchexecute?rpcids=MaZiqc&bl=boq_gemini-web-uiserver_20261212.01_p0",
                        "headers": [
                            { "name": "cookie", "value": "__Secure-1PSID=large_psid; SAPISID=large_sapi" }
                        ],
                        "postData": {
                            "text": "f.req=%5B%5D&at=ANboWQ_large_har%3A1797050000&"
                        }
                    },
                    "response": { "status": 200, "content": { "text": "" } }
                }
            ]
        },
        "seed_tasks": true
    });
    let req = json!({
        "method": "POST",
        "path": "/custom/gemini-web/har/import",
        "body": large_har.to_string()
    });
    let req_line = req.to_string();
    assert!(
        req_line.len() > 8 * 1024 * 1024,
        "test payload must exceed 8 MiB"
    );

    let mut child = Command::new(bin)
        .env("GEMINI_WEB_DB_PATH", &tmp_db)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn gemini-web-module");

    {
        let mut stdin = child.stdin.take().expect("stdin");
        writeln!(stdin, "{req_line}").expect("write large HAR request");
    }

    let output = child.wait_with_output().expect("wait child");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let resp: Value = serde_json::from_str(stdout.trim()).expect("valid JSON response");
    assert_eq!(resp["status"], 200, "large HAR must not fail with 413");
    let body: Value = serde_json::from_str(resp["body"].as_str().expect("body")).expect("json");
    assert_eq!(body["authuser"], 0);
    assert_eq!(body["cookie_present"], true);
    assert_eq!(body["at_token_present"], true);
    assert_eq!(
        body["build_label"],
        "boq_gemini-web-uiserver_20261212.01_p0"
    );

    let _ = std::fs::remove_file(&tmp_db);
}
