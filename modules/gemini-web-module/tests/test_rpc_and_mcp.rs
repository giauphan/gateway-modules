use gemini_web_module::domain::{
    ChatReply, ConversationSummary, ConversationTurn, DomainError, GeminiConfig,
};
use gemini_web_module::handlers::handle_request;
use gemini_web_module::ports::GeminiClientPort;
use gemini_web_module::service::GeminiWebService;
use gemini_web_module::storage::InMemoryTaskRepository;
use serde_json::{json, Value};
use std::sync::Arc;

struct MockGeminiClient;

impl GeminiClientPort for MockGeminiClient {
    fn send_prompt(
        &self,
        _cfg: &GeminiConfig,
        prompt: &str,
        model: &str,
        conversation_id: Option<&str>,
    ) -> Result<ChatReply, DomainError> {
        Ok(ChatReply {
            text: format!("Echo from Gemini ({model}): {prompt}"),
            model: model.to_string(),
            conversation_id: Some(conversation_id.unwrap_or("c_mock_conv_12345").to_string()),
            response_id: Some("r_mock_resp_67890".to_string()),
            candidate_id: Some("rc_mock_cand_11111".to_string()),
        })
    }

    fn list_conversations(
        &self,
        _cfg: &GeminiConfig,
        _limit: usize,
    ) -> Result<Vec<ConversationSummary>, DomainError> {
        Ok(vec![ConversationSummary {
            conversation_id: "c_mock_conv_12345".to_string(),
            title: "Mock Conversation".to_string(),
            snippet: Some("Mock snippet".to_string()),
            updated_at: None,
        }])
    }

    fn get_conversation(
        &self,
        _cfg: &GeminiConfig,
        conversation_id: &str,
        _limit: usize,
    ) -> Result<Vec<ConversationTurn>, DomainError> {
        Ok(vec![ConversationTurn {
            conversation_id: conversation_id.to_string(),
            response_id: Some("r_mock_resp_67890".to_string()),
            candidate_id: Some("rc_mock_cand_11111".to_string()),
            prompt: "hi".to_string(),
            response_text: "hello".to_string(),
            title: Some("Greeting".to_string()),
            model: Some("gemini-4-carbon".to_string()),
        }])
    }
}

fn make_service() -> GeminiWebService {
    GeminiWebService::new(
        Arc::new(InMemoryTaskRepository::new()),
        Arc::new(MockGeminiClient),
    )
}

fn parse_body(resp: &Value) -> Value {
    let raw = resp["body"].as_str().unwrap_or("{}");
    serde_json::from_str(raw).expect("valid json body")
}

#[test]
fn health_models_and_ui_routes() {
    let svc = make_service();

    let health = handle_request(
        &json!({"method": "GET", "path": "/custom/gemini-web/health"}),
        &svc,
    );
    assert_eq!(health["status"], 200);
    let hbody = parse_body(&health);
    assert_eq!(hbody["status"], "healthy");
    assert_eq!(hbody["table"], "mod_gemini_web_module__task");

    let models = handle_request(&json!({"method": "GET", "path": "/v1/models"}), &svc);
    assert_eq!(models["status"], 200);
    let mbody = parse_body(&models);
    assert!(mbody["data"].as_array().is_some_and(|a| !a.is_empty()));

    let ui = handle_request(
        &json!({"method": "GET", "path": "/custom/gemini-web/ui"}),
        &svc,
    );
    assert_eq!(ui["status"], 200);
    assert!(ui["body"]
        .as_str()
        .is_some_and(|s| s.contains("mod_gemini_web_module__task")));
}

#[test]
fn task_lifecycle_and_chat_completions() {
    let svc = make_service();

    let create = handle_request(
        &json!({
            "method": "POST",
            "path": "/tasks/create",
            "body": serde_json::to_string(&json!({
                "title": "Summarize",
                "prompt": "Summarize Rust ownership",
                "run_immediately": true
            })).unwrap()
        }),
        &svc,
    );
    assert_eq!(create["status"], 200);
    let cbody = parse_body(&create);
    assert_eq!(cbody["status"], "completed");
    assert!(cbody["result_text"]
        .as_str()
        .is_some_and(|s| s.contains("Summarize Rust ownership")));

    let chat = handle_request(
        &json!({
            "method": "POST",
            "path": "/v1/chat/completions",
            "body": serde_json::to_string(&json!({
                "model": "gemini-4-carbon",
                "messages": [{"role": "user", "content": "Ping"}]
            })).unwrap()
        }),
        &svc,
    );
    assert_eq!(chat["status"], 200);
    let chat_body = parse_body(&chat);
    assert_eq!(
        chat_body["choices"][0]["message"]["content"],
        "Echo from Gemini (gemini-4-carbon): Ping"
    );
}

#[test]
fn mcp_initialize_list_and_task_tools() {
    let svc = make_service();

    let list = handle_request(
        &json!({
            "method": "POST",
            "path": "/mcp",
            "body": serde_json::to_string(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/list"
            })).unwrap()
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
            "body": serde_json::to_string(&json!({
                "name": "gemini-web-module__create_task",
                "arguments": {
                    "title": "MCP Task",
                    "prompt": "Hello via MCP",
                    "run_immediately": true
                }
            })).unwrap()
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
        _conversation_id: Option<&str>,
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
            "body": serde_json::to_string(&json!({
                "name": "gemini-web-module__create_task",
                "arguments": {
                    "title": "Authuser 5 Task",
                    "prompt": "Fail test",
                    "authuser": 5,
                    "run_immediately": true
                }
            })).unwrap()
        }),
        &svc,
    );
    assert_eq!(call["status"], 200);
    let cbody = parse_body(&call);
    assert_eq!(cbody["isError"], true);
    let text = cbody["content"][0]["text"].as_str().unwrap_or("");
    assert!(text.contains("Simulated failure for authuser=5"));
}
