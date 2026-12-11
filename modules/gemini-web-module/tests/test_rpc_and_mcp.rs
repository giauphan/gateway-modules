use gemini_web_module::domain::{
    ChatReply, ConversationContext, ConversationSummary, ConversationTurn, DomainError,
    GeminiConfig,
};
use gemini_web_module::handlers::handle_request;
use gemini_web_module::ports::GeminiClientPort;
use gemini_web_module::service::GeminiWebService;
use gemini_web_module::storage::InMemoryTaskRepository;
use gemini_web_module::ui::render_dashboard_html;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct MockGeminiClient {
    last_continuation: Mutex<Option<ConversationContext>>,
    fail_next: AtomicBool,
}

impl GeminiClientPort for MockGeminiClient {
    fn send_prompt(
        &self,
        _cfg: &GeminiConfig,
        prompt: &str,
        model: &str,
        continuation: Option<&ConversationContext>,
    ) -> Result<ChatReply, DomainError> {
        *self.last_continuation.lock().expect("lock") = continuation.cloned();
        if self.fail_next.load(Ordering::SeqCst) {
            return Err(DomainError::Upstream("Upstream quota exceeded".to_string()));
        }
        let cid = continuation
            .map(|c| c.conversation_id.clone())
            .unwrap_or_else(|| "c_mock_conv_12345".to_string());
        Ok(ChatReply {
            text: format!("Echo from Gemini ({model}): {prompt}"),
            model: model.to_string(),
            conversation_id: Some(cid),
            response_id: Some("r_mock_resp_67890".to_string()),
            candidate_id: Some("rc_mock_cand_11111".to_string()),
        })
    }

    fn list_conversations(
        &self,
        _cfg: &GeminiConfig,
        limit: usize,
    ) -> Result<Vec<ConversationSummary>, DomainError> {
        let items: Vec<ConversationSummary> = (0..10)
            .take(limit)
            .map(|i| ConversationSummary {
                conversation_id: format!("c_mock_conv_{i}"),
                title: format!("Mock Conversation {i}"),
                snippet: Some("Mock snippet".to_string()),
                updated_at: None,
            })
            .collect();
        Ok(items)
    }

    fn get_conversation(
        &self,
        _cfg: &GeminiConfig,
        conversation_id: &str,
        limit: usize,
    ) -> Result<Vec<ConversationTurn>, DomainError> {
        let turns: Vec<ConversationTurn> = (0..8)
            .take(limit)
            .map(|i| ConversationTurn {
                conversation_id: conversation_id.to_string(),
                response_id: Some(format!("r_mock_resp_{i}")),
                candidate_id: Some(format!("rc_mock_cand_{i}")),
                prompt: format!("hi {i}"),
                response_text: format!("hello {i}"),
                title: Some("Greeting".to_string()),
                model: Some("gemini-4-carbon".to_string()),
            })
            .collect();
        Ok(turns)
    }
}

fn make_service_with_client() -> (GeminiWebService, Arc<MockGeminiClient>) {
    let client = Arc::new(MockGeminiClient::default());
    let svc = GeminiWebService::new(Arc::new(InMemoryTaskRepository::new()), client.clone());
    (svc, client)
}

fn make_service() -> GeminiWebService {
    make_service_with_client().0
}

fn parse_body(resp: &Value) -> Value {
    let raw = resp["body"].as_str().unwrap_or("{}");
    serde_json::from_str(raw).expect("valid json body")
}

#[test]
fn health_models_ui_security_headers_and_mount_prefix_boundary() {
    let svc = make_service();

    let health = handle_request(
        &json!({"method": "GET", "path": "/custom/gemini-web/health"}),
        &svc,
    );
    assert_eq!(health["status"], 200);
    let hbody = parse_body(&health);
    assert_eq!(hbody["status"], "healthy");
    assert_eq!(hbody["table"], "mod_gemini_web_module__task");

    // Prefix boundary: /custom/gemini-web-other MUST NOT match /custom/gemini-web
    for wrong_prefix in [
        "/custom/gemini-web-other",
        "/custom/gemini-web-other/health",
        "/custom/gemini-web2/ui",
    ] {
        let resp = handle_request(&json!({"method": "GET", "path": wrong_prefix}), &svc);
        assert_eq!(
            resp["status"], 404,
            "path '{wrong_prefix}' must not match mount prefix"
        );
    }

    let models = handle_request(&json!({"method": "GET", "path": "/v1/models"}), &svc);
    assert_eq!(models["status"], 200);
    let mbody = parse_body(&models);
    assert!(mbody["data"].as_array().is_some_and(|a| !a.is_empty()));

    let ui = handle_request(
        &json!({"method": "GET", "path": "/custom/gemini-web/ui"}),
        &svc,
    );
    assert_eq!(ui["status"], 200);
    assert_eq!(ui["headers"]["x-frame-options"], "SAMEORIGIN");
    assert_eq!(ui["headers"]["x-content-type-options"], "nosniff");
    assert!(ui["headers"]["content-security-policy"]
        .as_str()
        .is_some_and(|csp| csp.contains("frame-ancestors 'self'")));
    assert!(ui["body"]
        .as_str()
        .is_some_and(|s| s.contains("mod_gemini_web_module__task")));
}

#[test]
fn gateway_modules_mount_config_html_trailing_slashes_and_restful_tasks_routes() {
    let svc = make_service();

    // 1. GET /modules/gemini-web-module/config with Accept: text/html returns tabbed UI HTML
    let cfg_html = handle_request(
        &json!({
            "method": "GET",
            "path": "/modules/gemini-web-module/config/",
            "headers": { "accept": "text/html,application/xhtml+xml" }
        }),
        &svc,
    );
    assert_eq!(cfg_html["status"], 200);
    assert!(cfg_html["headers"]["content-type"]
        .as_str()
        .is_some_and(|ct| ct.contains("text/html")));
    assert!(cfg_html["body"]
        .as_str()
        .is_some_and(|b| b.contains("tab-btn-tasks")));

    // 2. GET /modules/gemini-web-module/config without HTML Accept returns JSON
    let cfg_json = handle_request(
        &json!({
            "method": "GET",
            "path": "/modules/gemini-web-module/config"
        }),
        &svc,
    );
    assert_eq!(cfg_json["status"], 200);
    assert_eq!(parse_body(&cfg_json)["status"], "ok");

    // 3. POST /custom/gemini-web/tasks/ (REST create with trailing slash)
    let created = handle_request(
        &json!({
            "method": "POST",
            "path": "/custom/gemini-web/tasks/",
            "body": json!({
                "title": "REST Created Task",
                "prompt": "Hello REST task"
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(created["status"], 200);
    let tid = parse_body(&created)["id"].as_str().unwrap().to_string();

    // 4. GET /tasks/<id>, PATCH /tasks/<id>, POST /tasks/<id>/run, POST /tasks/<id>/cancel, DELETE /tasks/<id>
    let get_one = handle_request(
        &json!({"method": "GET", "path": format!("/tasks/{tid}")}),
        &svc,
    );
    assert_eq!(get_one["status"], 200);
    assert_eq!(parse_body(&get_one)["title"], "REST Created Task");

    let patched = handle_request(
        &json!({
            "method": "PATCH",
            "path": format!("/tasks/{tid}"),
            "body": json!({ "title": "Edited Title", "prompt": "Updated prompt" }).to_string()
        }),
        &svc,
    );
    assert_eq!(patched["status"], 200);
    assert_eq!(parse_body(&patched)["title"], "Edited Title");
    assert_eq!(parse_body(&patched)["prompt"], "Updated prompt");

    let ran = handle_request(
        &json!({"method": "POST", "path": format!("/tasks/{tid}/run")}),
        &svc,
    );
    assert_eq!(ran["status"], 200);
    assert_eq!(parse_body(&ran)["status"], "completed");
    assert!(parse_body(&ran)["result_text"]
        .as_str()
        .is_some_and(|t| t.contains("Updated prompt")));

    let cancelled = handle_request(
        &json!({"method": "POST", "path": format!("/tasks/{tid}/cancel")}),
        &svc,
    );
    assert_eq!(cancelled["status"], 200);
    assert_eq!(parse_body(&cancelled)["status"], "cancelled");

    let deleted = handle_request(
        &json!({"method": "DELETE", "path": format!("/tasks/{tid}")}),
        &svc,
    );
    assert_eq!(deleted["status"], 200);
    assert_eq!(parse_body(&deleted)["deleted"], true);
}

#[test]
fn browser_inline_har_content_and_raw_har_dropzone_seed_tasks() {
    let svc = make_service();
    let hnv_inner = serde_json::json!([[[
        ["c_inline_01", "r_inline_01"],
        null,
        [["inline prompt"]],
        [[["rc_inline_01", ["inline reply"]]]]
    ]]])
    .to_string();
    let envelope =
        serde_json::json!([["wrb.fr", "hNvQHb", hnv_inner, null, null, null, "generic"]])
            .to_string();
    let har_obj = json!({
        "log": {
            "entries": [{
                "request": {
                    "url": "https://gemini.google.com/u/2/_/BardChatUi/data/batchexecute?rpcids=hNvQHb",
                    "headers": [{ "name": "Cookie", "value": "SAPISID=inline_sapi" }]
                },
                "response": {
                    "content": { "text": format!(")]}}'\n\n100\n{envelope}") }
                }
            }]
        }
    });

    let resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/custom/gemini-web/har/import",
            "body": json!({ "har_content": har_obj.to_string(), "seed_tasks": true }).to_string()
        }),
        &svc,
    );
    assert_eq!(resp["status"], 200);
    assert_eq!(
        parse_body(&resp)["seeded_task_ids"]
            .as_array()
            .map(Vec::len),
        Some(1)
    );

    // Direct raw HAR dropzone body on /v1/config/har
    let drop_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/custom/gemini-web/v1/config/har",
            "body": har_obj.to_string()
        }),
        &svc,
    );
    assert_eq!(drop_resp["status"], 200);
}

#[test]
fn get_requests_on_mutating_routes_rejected_with_405() {
    let svc = make_service();
    for route in [
        "/v1/chat/completions",
        "/chat/completions",
        "/tasks/create",
        "/tasks/update",
        "/tasks/delete",
        "/tasks/run",
        "/tasks/cancel",
        "/har/import",
        "/tools/call",
    ] {
        let resp = handle_request(&json!({"method": "GET", "path": route}), &svc);
        assert_eq!(
            resp["status"], 405,
            "GET on mutating route '{route}' must return 405"
        );
    }

    // Verify DELETE is accepted on /tasks/delete
    let created = handle_request(
        &json!({
            "method": "POST",
            "path": "/tasks/create",
            "body": json!({ "prompt": "Delete me via DELETE" }).to_string()
        }),
        &svc,
    );
    let tid = parse_body(&created)["id"].as_str().unwrap().to_string();
    let del_resp = handle_request(
        &json!({
            "method": "DELETE",
            "path": format!("/tasks/delete?id={tid}")
        }),
        &svc,
    );
    assert_eq!(del_resp["status"], 200);
    assert_eq!(parse_body(&del_resp)["deleted"], true);
}

#[test]
fn task_lifecycle_chat_completions_and_multi_turn_continuation() {
    let (svc, client) = make_service_with_client();

    let chat1 = handle_request(
        &json!({
            "method": "POST",
            "path": "/v1/chat/completions",
            "body": json!({
                "model": "gemini-4-carbon",
                "messages": [{"role": "user", "content": "Ping"}]
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(chat1["status"], 200);
    let chat1_body = parse_body(&chat1);
    assert_eq!(chat1_body["conversation_id"], "c_mock_conv_12345");
    assert!(client.last_continuation.lock().expect("lock").is_none());

    let chat2 = handle_request(
        &json!({
            "method": "POST",
            "path": "/v1/chat/completions",
            "body": json!({
                "model": "gemini-4-carbon",
                "conversation_id": "c_mock_conv_12345",
                "messages": [{"role": "user", "content": "Follow up"}]
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(chat2["status"], 200);
    let captured = client
        .last_continuation
        .lock()
        .expect("lock")
        .clone()
        .expect("continuation propagated");
    assert_eq!(captured.conversation_id, "c_mock_conv_12345");
    assert_eq!(captured.response_id.as_deref(), Some("r_mock_resp_67890"));
    assert_eq!(captured.candidate_id.as_deref(), Some("rc_mock_cand_11111"));
}

#[test]
fn failed_rerun_clears_stale_result_text_and_shows_error_in_ui() {
    let (svc, client) = make_service_with_client();

    let create = handle_request(
        &json!({
            "method": "POST",
            "path": "/tasks/create",
            "body": json!({
                "title": "Rerunnable Task",
                "prompt": "Initial run",
                "run_immediately": true
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(create["status"], 200);
    let created_body = parse_body(&create);
    let task_id = created_body["id"].as_str().expect("task id");
    assert_eq!(created_body["status"], "completed");
    assert!(created_body["result_text"]
        .as_str()
        .is_some_and(|s| s.contains("Initial run")));

    client.fail_next.store(true, Ordering::SeqCst);
    let rerun = handle_request(
        &json!({
            "method": "POST",
            "path": "/tasks/run",
            "body": json!({ "id": task_id }).to_string()
        }),
        &svc,
    );
    assert_eq!(rerun["status"], 200);
    let failed_body = parse_body(&rerun);
    assert_eq!(failed_body["status"], "failed");
    assert!(
        failed_body["result_text"].is_null(),
        "stale result_text must be cleared on failed re-run"
    );
    assert!(failed_body["error_message"]
        .as_str()
        .is_some_and(|s| s.contains("Upstream quota exceeded")));

    let ui = handle_request(&json!({"method": "GET", "path": "/ui"}), &svc);
    let html = ui["body"].as_str().expect("html");
    assert!(html.contains("Upstream quota exceeded"));
    assert!(!html.contains("Echo from Gemini"));
}

#[test]
fn config_update_rederives_and_clears_sapisid_and_blocks_exfiltration_urls() {
    let svc = make_service();

    let res1 = handle_request(
        &json!({
            "method": "POST",
            "path": "/config",
            "body": json!({
                "cookie": "__Secure-1PSID=psid_1; __Secure-3PAPISID=derived_3p_sapi"
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(res1["status"], 200);
    assert_eq!(svc.load_config().sapisid, "derived_3p_sapi");

    let res2 = handle_request(
        &json!({
            "method": "POST",
            "path": "/config",
            "body": json!({
                "cookie": "__Secure-1PSID=psid_without_sapisid"
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(res2["status"], 200);
    assert!(svc.load_config().sapisid.is_empty());

    let res3 = handle_request(
        &json!({
            "method": "POST",
            "path": "/config",
            "body": json!({
                "cookie": "__Secure-1PSID=psid_2; SAPISID=from_cookie",
                "sapisid": "explicit_override"
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(res3["status"], 200);
    assert_eq!(svc.load_config().sapisid, "explicit_override");

    // SSRF and untrusted credential-exfiltration domains are rejected with 400
    for bad_url in [
        "https://127.0.0.1/evil",
        "https://attacker.example.com",
        "https://gemini.google.com/non_origin_path",
    ] {
        let bad_resp = handle_request(
            &json!({
                "method": "POST",
                "path": "/config",
                "body": json!({ "base_url": bad_url }).to_string()
            }),
            &svc,
        );
        assert_eq!(
            bad_resp["status"], 400,
            "bad base_url '{bad_url}' should fail"
        );
    }
}

#[test]
fn query_string_limit_is_honored_on_conversations_and_tasks() {
    let svc = make_service();
    for i in 0..4 {
        handle_request(
            &json!({
                "method": "POST",
                "path": "/tasks/create",
                "body": json!({ "prompt": format!("Task {i}") }).to_string()
            }),
            &svc,
        );
    }

    let tasks_resp = handle_request(&json!({"method": "GET", "path": "/tasks?limit=2"}), &svc);
    assert_eq!(tasks_resp["status"], 200);
    assert_eq!(parse_body(&tasks_resp)["count"], 2);

    let conv_resp = handle_request(
        &json!({"method": "GET", "path": "/conversations?limit=3"}),
        &svc,
    );
    assert_eq!(conv_resp["status"], 200);
    assert_eq!(parse_body(&conv_resp)["count"], 3);

    let turns_resp = handle_request(
        &json!({"method": "GET", "path": "/conversations/get?conversation_id=c_test&limit=2"}),
        &svc,
    );
    assert_eq!(turns_resp["status"], 200);
    assert_eq!(parse_body(&turns_resp)["count"], 2);
}

#[test]
fn ui_escapes_xss_in_mount_model_and_task_fields() {
    let cfg = GeminiConfig {
        default_model: "<img src=x onerror=alert(1)>".to_string(),
        ..GeminiConfig::default()
    };
    let html = render_dashboard_html("\";</script><script>alert(1)</script>", &cfg, &[]);
    assert!(!html.contains("<img src=x"));
    assert!(!html.contains("</script><script>alert(1)"));
    assert!(html.contains("\\u003c/script\\u003e"));
}

#[test]
fn mcp_notifications_without_id_return_202_empty_and_tools_work() {
    let svc = make_service();

    // JSON-RPC 2.0 notification without id MUST return HTTP 202 with empty body
    let notif = handle_request(
        &json!({
            "method": "POST",
            "path": "/mcp",
            "body": json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized"
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(notif["status"], 202);
    assert_eq!(notif["body"], "");

    let list = handle_request(
        &json!({
            "method": "POST",
            "path": "/mcp",
            "body": json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/list"
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(list["status"], 200);
    let lbody = parse_body(&list);
    assert!(lbody["result"]["tools"]
        .as_array()
        .is_some_and(|a| a.len() >= 10));

    let call = handle_request(
        &json!({
            "method": "POST",
            "path": "/tools/call",
            "body": json!({
                "name": "gemini-web-module__create_task",
                "arguments": {
                    "title": "MCP Task",
                    "prompt": "Hello via MCP",
                    "run_immediately": true
                }
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(call["status"], 200);
    let cbody = parse_body(&call);
    let text = cbody["content"][0]["text"].as_str().unwrap_or("");
    assert!(text.contains("MCP Task"));
    assert!(text.contains("completed"));
}

struct FailingGeminiClient;

impl GeminiClientPort for FailingGeminiClient {
    fn send_prompt(
        &self,
        cfg: &GeminiConfig,
        _prompt: &str,
        _model: &str,
        _continuation: Option<&ConversationContext>,
    ) -> Result<ChatReply, DomainError> {
        Err(DomainError::Upstream(format!(
            "Simulated failure for authuser={}",
            cfg.authuser
        )))
    }

    fn list_conversations(
        &self,
        _cfg: &GeminiConfig,
        _limit: usize,
    ) -> Result<Vec<ConversationSummary>, DomainError> {
        Ok(Vec::new())
    }

    fn get_conversation(
        &self,
        _cfg: &GeminiConfig,
        _conversation_id: &str,
        _limit: usize,
    ) -> Result<Vec<ConversationTurn>, DomainError> {
        Ok(Vec::new())
    }
}

#[test]
fn run_task_uses_task_authuser_and_mcp_marks_failed_task_as_error() {
    let svc = GeminiWebService::new(
        Arc::new(InMemoryTaskRepository::new()),
        Arc::new(FailingGeminiClient),
    );
    let call = handle_request(
        &json!({
            "method": "POST",
            "path": "/tools/call",
            "body": json!({
                "name": "gemini-web-module__create_task",
                "arguments": {
                    "title": "Authuser 5 Task",
                    "prompt": "Fail test",
                    "authuser": 5,
                    "run_immediately": true
                }
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(call["status"], 200);
    let cbody = parse_body(&call);
    assert_eq!(cbody["isError"], true);
    let text = cbody["content"][0]["text"].as_str().unwrap_or("");
    assert!(text.contains("Simulated failure for authuser=5"));
}
