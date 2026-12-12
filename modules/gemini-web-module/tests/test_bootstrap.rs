use gemini_web_module::bootstrap::{extract_bootstrap_from_app_html, parse_session_input};
use gemini_web_module::client::{HttpTransport, LiveGeminiClient, RawHttpResponse};
use gemini_web_module::domain::{
    ChatReply, ConversationContext, ConversationSummary, ConversationTurn, DomainError,
    GeminiConfig,
};
use gemini_web_module::handlers::handle_request;
use gemini_web_module::ports::GeminiClientPort;
use gemini_web_module::service::GeminiWebService;
use gemini_web_module::storage::InMemoryTaskRepository;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

#[test]
fn parses_raw_cookie_curl_and_netscape_formats() {
    let raw = parse_session_input("Cookie: __Secure-1PSID=abc; SAPISID=sapi_123")
        .expect("parse raw cookie");
    assert_eq!(raw.source, "cookie");
    assert_eq!(
        raw.cookie.as_deref(),
        Some("__Secure-1PSID=abc; SAPISID=sapi_123")
    );

    let curl = r#"curl 'https://gemini.google.com/_/BardChatUi/data/batchexecute?rpcids=MaZiqc&bl=boq_gemini-web-uiserver_20261211.06_p0' \
  -H 'x-goog-api-key: AIzaSyTestKey12345678901234567890123456' \
  -b '__Secure-1PSID=psid_curl; SAPISID=sapi_curl' \
  --data-raw 'f.req=%5B%5D&at=ANboWQ_curl_token%3A1797000000&'"#;
    let parsed_curl = parse_session_input(curl).expect("parse curl");
    assert_eq!(parsed_curl.source, "curl");
    assert_eq!(parsed_curl.authuser, Some(0));
    assert_eq!(
        parsed_curl.cookie.as_deref(),
        Some("__Secure-1PSID=psid_curl; SAPISID=sapi_curl")
    );
    assert_eq!(
        parsed_curl.at_token.as_deref(),
        Some("ANboWQ_curl_token:1797000000")
    );
    assert_eq!(
        parsed_curl.api_key.as_deref(),
        Some("AIzaSyTestKey12345678901234567890123456")
    );
    assert_eq!(
        parsed_curl.build_label.as_deref(),
        Some("boq_gemini-web-uiserver_20261211.06_p0")
    );

    let netscape = "\
# Netscape HTTP Cookie File
.example.com\tTRUE\t/\tTRUE\t0\tignored\tbad
.google.com\tTRUE\t/\tTRUE\t0\t__Secure-1PSID\tns_psid
gemini.google.com\tFALSE\t/\tTRUE\t0\tSAPISID\tns_sapi
";
    let parsed_ns = parse_session_input(netscape).expect("parse netscape");
    assert_eq!(parsed_ns.source, "netscape");
    assert_eq!(
        parsed_ns.cookie.as_deref(),
        Some("__Secure-1PSID=ns_psid; SAPISID=ns_sapi")
    );

    assert!(parse_session_input("   ").is_err());
    assert!(parse_session_input("not a cookie or curl").is_err());
}

#[test]
fn extracts_wiz_tokens_and_auth_state_from_app_html() {
    let logged_in_html = r#"<html><script>WIZ_global_data = {"SNlM0e":"ANboWQ_live:1797050000","cfb2h":"boq_gemini-web-uiserver_20261212.01_p0","oPEP7c":"tester@gmail.com"};</script><div>Tiếng Việt geminiweb-pa key AIzaSyAbCdEfGhIjKlMnOpQrStUvWxYz0123456</div></html>"#;
    let info = extract_bootstrap_from_app_html(logged_in_html);
    assert!(info.authenticated);
    assert_eq!(info.at_token.as_deref(), Some("ANboWQ_live:1797050000"));
    assert_eq!(
        info.build_label.as_deref(),
        Some("boq_gemini-web-uiserver_20261212.01_p0")
    );
    assert_eq!(info.email.as_deref(), Some("tester@gmail.com"));
    assert_eq!(
        info.api_key.as_deref(),
        Some("AIzaSyAbCdEfGhIjKlMnOpQrStUvWxYz0123456")
    );

    let logged_out_html = r#"<html><script>WIZ_global_data = {"cfb2h":"boq_gemini-web-uiserver_20261212.01_p0","S06Grb":""};</script><a href="https://accounts.google.com/ServiceLogin">Sign in</a></html>"#;
    let out_info = extract_bootstrap_from_app_html(logged_out_html);
    assert!(!out_info.authenticated);
    assert_eq!(out_info.at_token, None);
}

struct MockBootstrapClient {
    html: String,
}

impl GeminiClientPort for MockBootstrapClient {
    fn send_prompt(
        &self,
        _cfg: &GeminiConfig,
        _prompt: &str,
        _model: &str,
        _continuation: Option<&ConversationContext>,
    ) -> Result<ChatReply, DomainError> {
        Err(DomainError::Upstream("unused".to_string()))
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

    fn fetch_app_page(&self, _cfg: &GeminiConfig) -> Result<String, DomainError> {
        Ok(self.html.clone())
    }
}

#[test]
fn http_and_mcp_bootstrap_session_auto_extracts_tokens_and_persists_config() {
    let repo = Arc::new(InMemoryTaskRepository::new());
    let client = Arc::new(MockBootstrapClient {
        html: r#"<script>WIZ_global_data={"SNlM0e":"ANboWQ_fresh:999","cfb2h":"boq_fresh_bl","oPEP7c":"user@example.com"};</script>"#.to_string(),
    });
    let service = GeminiWebService::new(repo, client);

    let req = json!({
        "method": "POST",
        "path": "/custom/gemini-web/session/bootstrap",
        "body": json!({
            "input": "__Secure-1PSID=abc; SAPISID=sapi_ok",
            "authuser": 0,
            "verify_live": true
        }).to_string()
    });
    let resp = handle_request(&req, &service);
    assert_eq!(resp["status"], 200);
    let body: Value = serde_json::from_str(resp["body"].as_str().expect("body")).expect("json");
    assert_eq!(body["authenticated"], true);
    assert_eq!(body["email"], "user@example.com");
    assert_eq!(body["at_token_configured"], true);
    assert_eq!(body["authuser"], 0);
    assert_eq!(body["build_label"], "boq_fresh_bl");

    let saved = service.load_config();
    assert_eq!(saved.at_token, "ANboWQ_fresh:999");
    assert_eq!(saved.sapisid, "sapi_ok");

    // Verify MCP tool bootstrap_session works without re-sending cookie (tests current session)
    let mcp_req = json!({
        "method": "POST",
        "path": "/custom/gemini-web/tools/call",
        "body": json!({
            "name": "bootstrap_session",
            "arguments": { "verify_live": true }
        }).to_string()
    });
    let mcp_resp = handle_request(&mcp_req, &service);
    assert_eq!(mcp_resp["status"], 200);
    assert!(mcp_resp["body"]
        .as_str()
        .expect("mcp body")
        .contains("user@example.com"));
}

struct AutoRefreshTransport {
    post_count: Mutex<usize>,
}

impl HttpTransport for AutoRefreshTransport {
    fn post(
        &self,
        _url: &str,
        _headers: &[(String, String)],
        body: &[u8],
        _timeout_secs: u64,
    ) -> Result<RawHttpResponse, DomainError> {
        let mut count = self.post_count.lock().expect("lock");
        *count += 1;
        let body_str = String::from_utf8_lossy(body);
        if *count == 1 {
            // Simulate expired XSRF token [7] error
            return Ok(RawHttpResponse {
                headers: HashMap::new(),
                body: ")]}'\n\n90\n[[\"wrb.fr\",\"MaZiqc\",null,null,null,[7],\"generic\"]]\n"
                    .to_string(),
            });
        }
        assert!(
            body_str.contains("SNlM0e_refreshed"),
            "retry must use refreshed SNlM0e token: {body_str}"
        );
        Ok(RawHttpResponse {
            headers: HashMap::new(),
            body: ")]}'\n\n120\n[[\"wrb.fr\",\"MaZiqc\",\"[null,null,[[\\\"c_111\\\",\\\"Refreshed Chat\\\"]]]\",null,null,null,\"generic\"]]\n"
                .to_string(),
        })
    }

    fn get(
        &self,
        url: &str,
        _headers: &[(String, String)],
        _timeout_secs: u64,
    ) -> Result<RawHttpResponse, DomainError> {
        assert!(url.ends_with("/app"), "expected /app fetch, got {url}");
        Ok(RawHttpResponse {
            headers: HashMap::new(),
            body: r#"<script>WIZ_global_data={"SNlM0e":"SNlM0e_refreshed","cfb2h":"boq_new"};</script>"#.to_string(),
        })
    }
}

#[test]
fn batchexecute_auto_refreshes_snlm0e_once_on_xsrf_failure() {
    let transport = Arc::new(AutoRefreshTransport {
        post_count: Mutex::new(0),
    });
    let client = LiveGeminiClient::with_transport(transport);
    let cfg = GeminiConfig {
        authuser: 0,
        cookie: "__Secure-1PSID=abc; SAPISID=sapi".to_string(),
        at_token: "stale_token".to_string(),
        ..GeminiConfig::default()
    };
    let convs = client
        .list_conversations(&cfg, 5)
        .expect("must succeed after auto-refreshing SNlM0e");
    assert_eq!(convs.len(), 1);
    assert_eq!(convs[0].conversation_id, "c_111");
    assert_eq!(convs[0].title, "Refreshed Chat");
}

#[test]
fn extracts_d2zjae_api_key_from_wiz_global_data() {
    let html = r#"<script>WIZ_global_data={"SNlM0e":"ANboWQ:123","cfb2h":"boq_test","d2zJAe":"AIzaSyAPW83vB9zFQqfpMup_cMJdELqDQkWvTho"};</script>"#;
    let info = extract_bootstrap_from_app_html(html);
    assert!(info.authenticated);
    assert_eq!(
        info.api_key.as_deref(),
        Some("AIzaSyAPW83vB9zFQqfpMup_cMJdELqDQkWvTho")
    );
}

struct StreamGenerateMockTransport;

impl HttpTransport for StreamGenerateMockTransport {
    fn post(
        &self,
        url: &str,
        _headers: &[(String, String)],
        body: &[u8],
        _timeout_secs: u64,
    ) -> Result<RawHttpResponse, DomainError> {
        assert!(
            url.contains("BardFrontendService/StreamGenerate"),
            "expected StreamGenerate URL, got {url}"
        );
        let body_str = String::from_utf8_lossy(body);
        assert!(body_str.contains("at=SNlM0e_live"));
        let chunk1 = r#"[["wrb.fr",null,"[null,[\"c_sg_001\",\"r_sg_001\"],null,null,[[\"rc_sg_001\",[\"Partial\"]]]]",null,null,null,"generic"]]"#;
        let chunk2 = r#"[["wrb.fr",null,"[null,[\"c_sg_001\",\"r_sg_001\"],null,null,[[\"rc_sg_001\",[\"Final Gemini Reply!\"]]]]",null,null,null,"generic"]]"#;
        Ok(RawHttpResponse {
            headers: HashMap::new(),
            body: format!(
                ")]}}'\n\n{}\n{}\n{}\n{}\n",
                chunk1.len(),
                chunk1,
                chunk2.len(),
                chunk2
            ),
        })
    }

    fn get(
        &self,
        _url: &str,
        _headers: &[(String, String)],
        _timeout_secs: u64,
    ) -> Result<RawHttpResponse, DomainError> {
        Err(DomainError::Upstream("unexpected GET".to_string()))
    }
}

#[test]
fn send_prompt_uses_stream_generate_when_at_token_is_configured() {
    let client = LiveGeminiClient::with_transport(Arc::new(StreamGenerateMockTransport));
    let cfg = GeminiConfig {
        authuser: 0,
        cookie: "__Secure-1PSID=abc; SAPISID=sapi".to_string(),
        at_token: "SNlM0e_live".to_string(),
        ..GeminiConfig::default()
    };
    let reply = client
        .send_prompt(&cfg, "Hello Gemini", "gemini-4-carbon", None)
        .expect("StreamGenerate reply");
    assert_eq!(reply.text, "Final Gemini Reply!");
    assert_eq!(reply.conversation_id.as_deref(), Some("c_sg_001"));
    assert_eq!(reply.response_id.as_deref(), Some("r_sg_001"));
    assert_eq!(reply.candidate_id.as_deref(), Some("rc_sg_001"));
}

#[test]
fn config_and_ui_show_masked_saved_session_preview_without_leaking_raw_secrets() {
    let repo = Arc::new(InMemoryTaskRepository::new());
    let client = Arc::new(MockBootstrapClient {
        html: String::new(),
    });
    let service = GeminiWebService::new(repo, client);

    let secret_psid = "g.a000FQkYwboG2FtdrICp64zIswoJ96BAVc_SECRET_VALUE_9999";
    let secret_at = "ANboWQ6Vyu7h0yzwz6eY_SECRET_AT:1797050000";
    let secret_key = "AIzaSyAPW83vB9zFQqfpMup_cMJdELqDQkWvTho";

    let save_req = json!({
        "method": "POST",
        "path": "/custom/gemini-web/config",
        "body": json!({
            "authuser": 0,
            "cookie": format!("__Secure-1PSID={secret_psid}; SAPISID=rKAsCUT848tAeqsO/AobDwkEyredzP76K3"),
            "at_token": secret_at,
            "api_key": secret_key
        }).to_string()
    });
    let save_resp = handle_request(&save_req, &service);
    assert_eq!(save_resp["status"], 200);
    let body_str = save_resp["body"].as_str().expect("body");
    assert!(!body_str.contains(secret_psid), "must not leak raw PSID");
    assert!(!body_str.contains(secret_at), "must not leak raw at_token");
    assert!(!body_str.contains(secret_key), "must not leak raw api_key");

    let cfg_json: Value = serde_json::from_str(body_str).expect("json");
    assert_eq!(cfg_json["cookie_count"], 2);
    assert!(cfg_json["cookie_preview"]
        .as_str()
        .expect("cookie_preview")
        .contains("2 cookie(s)"));
    assert_eq!(cfg_json["at_token_preview"], "ANboWQ6V...0000");
    assert_eq!(cfg_json["api_key_preview"], "AIzaSyAP...vTho");

    let ui_req = json!({
        "method": "GET",
        "path": "/custom/gemini-web/ui"
    });
    let ui_resp = handle_request(&ui_req, &service);
    assert_eq!(ui_resp["status"], 200);
    let html = ui_resp["body"].as_str().expect("html");
    assert!(html.contains("savedCookiePreview"));
    assert!(html.contains("2 cookie(s)"));
    assert!(html.contains("ANboWQ6V...0000"));
    assert!(!html.contains(secret_psid), "HTML must not leak raw PSID");
}

struct CookieOnlyAutoBootstrapTransport;

impl HttpTransport for CookieOnlyAutoBootstrapTransport {
    fn post(
        &self,
        url: &str,
        _headers: &[(String, String)],
        body: &[u8],
        _timeout_secs: u64,
    ) -> Result<RawHttpResponse, DomainError> {
        assert!(
            url.contains("BardFrontendService/StreamGenerate"),
            "cookie-only config must auto-bootstrap into StreamGenerate, got {url}"
        );
        let body_str = String::from_utf8_lossy(body);
        assert!(body_str.contains("at=SNlM0e_auto_boot"));
        let chunk = r#"[["wrb.fr",null,"[null,[\"c_auto_1\",\"r_auto_1\"],null,null,[[\"rc_auto_1\",[\"Auto-bootstrapped OK\"]]]]",null,null,null,"generic"]]"#;
        Ok(RawHttpResponse {
            headers: HashMap::new(),
            body: format!(")]}}'\n\n{}\n{}\n", chunk.len(), chunk),
        })
    }

    fn get(
        &self,
        url: &str,
        _headers: &[(String, String)],
        _timeout_secs: u64,
    ) -> Result<RawHttpResponse, DomainError> {
        assert!(url.ends_with("/app"), "expected /app bootstrap, got {url}");
        Ok(RawHttpResponse {
            headers: HashMap::new(),
            body: r#"<script>WIZ_global_data={"SNlM0e":"SNlM0e_auto_boot","cfb2h":"boq_auto"};</script>"#.to_string(),
        })
    }
}

#[test]
fn send_prompt_with_cookie_only_auto_bootstraps_snlm0e_instead_of_hitting_process_session_403() {
    let client = LiveGeminiClient::with_transport(Arc::new(CookieOnlyAutoBootstrapTransport));
    let cfg = GeminiConfig {
        authuser: 0,
        cookie: "__Secure-1PSID=abc; SAPISID=sapi".to_string(),
        at_token: String::new(),
        api_key: String::new(),
        ..GeminiConfig::default()
    };
    let reply = client
        .send_prompt(&cfg, "Hello", "gemini-4-carbon", None)
        .expect("must auto-bootstrap SNlM0e and succeed via StreamGenerate");
    assert_eq!(reply.text, "Auto-bootstrapped OK");
    assert_eq!(reply.conversation_id.as_deref(), Some("c_auto_1"));
}

struct AuthuserFallbackClient;

impl GeminiClientPort for AuthuserFallbackClient {
    fn send_prompt(
        &self,
        _cfg: &GeminiConfig,
        _prompt: &str,
        _model: &str,
        _continuation: Option<&ConversationContext>,
    ) -> Result<ChatReply, DomainError> {
        Err(DomainError::Upstream("unused".to_string()))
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

    fn fetch_app_page(&self, cfg: &GeminiConfig) -> Result<String, DomainError> {
        if cfg.authuser == 2 {
            // Simulate empty 302 redirect body for /u/2/app on single-account cookie
            return Ok(String::new());
        }
        assert_eq!(cfg.authuser, 0);
        Ok(r#"<script>WIZ_global_data={"SNlM0e":"ANboWQ_root:123","cfb2h":"boq_root_bl","oPEP7c":"single@gmail.com","d2zJAe":"AIzaSyAPW83vB9zFQqfpMup_cMJdELqDQkWvTho"};</script>"#.to_string())
    }
}

#[test]
fn bootstrap_session_auto_falls_back_from_default_authuser_2_to_0_on_empty_302() {
    let repo = Arc::new(InMemoryTaskRepository::new());
    let service = GeminiWebService::new(repo, Arc::new(AuthuserFallbackClient));
    let res = service
        .bootstrap_session(Some("__Secure-1PSID=abc; SAPISID=sapi"), None, true)
        .expect("bootstrap must succeed via authuser=0 fallback");
    assert!(res.authenticated);
    assert_eq!(res.authuser, 0);
    assert_eq!(res.email.as_deref(), Some("single@gmail.com"));
    assert!(res.at_token_configured);
    assert!(res.api_key_configured);
}

#[test]
fn parses_devtools_request_headers_alternating_and_colon_formats() {
    let alternating = ":authority\ngemini.google.com\n:method\nPOST\n:path\n/_/BardChatUi/data/batchexecute?rpcids=aPya6c&bl=boq_gemini-web-uiserver_20261211.12_p0&hl=en-GB\n:scheme\nhttps\ncookie\n__Secure-1PSID=alt_psid; SAPISID=alt_sapi\norigin\nhttps://gemini.google.com\nuser-agent\nMozilla/5.0\n";
    let parsed_alt = parse_session_input(alternating).expect("alternating DevTools headers");
    assert_eq!(parsed_alt.source, "headers");
    assert_eq!(
        parsed_alt.cookie.as_deref(),
        Some("__Secure-1PSID=alt_psid; SAPISID=alt_sapi")
    );
    assert_eq!(parsed_alt.authuser, Some(0));
    assert_eq!(
        parsed_alt.build_label.as_deref(),
        Some("boq_gemini-web-uiserver_20261211.12_p0")
    );

    let colon = ":authority: gemini.google.com\n:path: /u/1/_/BardChatUi/data/batchexecute?bl=boq_u1\ncookie: __Secure-1PSID=col_psid; SAPISID=col_sapi\nx-goog-api-key: AIzaSyAPW83vB9zFQqfpMup_cMJdELqDQkWvTho\n";
    let parsed_col = parse_session_input(colon).expect("colon DevTools headers");
    assert_eq!(parsed_col.source, "headers");
    assert_eq!(
        parsed_col.cookie.as_deref(),
        Some("__Secure-1PSID=col_psid; SAPISID=col_sapi")
    );
    assert_eq!(parsed_col.authuser, Some(1));
    assert_eq!(parsed_col.build_label.as_deref(), Some("boq_u1"));
    assert_eq!(
        parsed_col.api_key.as_deref(),
        Some("AIzaSyAPW83vB9zFQqfpMup_cMJdELqDQkWvTho")
    );
}

#[test]
fn send_prompt_with_api_key_and_empty_at_token_prefers_stream_generate_over_process_session() {
    let client = LiveGeminiClient::with_transport(Arc::new(CookieOnlyAutoBootstrapTransport));
    let cfg = GeminiConfig {
        authuser: 0,
        cookie: "__Secure-1PSID=abc; SAPISID=sapi".to_string(),
        at_token: String::new(),
        api_key: "AIzaSyAPW83vB9zFQqfpMup_cMJdELqDQkWvTho".to_string(),
        ..GeminiConfig::default()
    };
    let reply = client
        .send_prompt(&cfg, "Hello", "gemini-4-carbon", None)
        .expect("must bootstrap SNlM0e and use StreamGenerate instead of legacy processSession");
    assert_eq!(reply.text, "Auto-bootstrapped OK");
    assert_eq!(reply.conversation_id.as_deref(), Some("c_auto_1"));
}

struct DeletedThreadClient;

impl GeminiClientPort for DeletedThreadClient {
    fn send_prompt(
        &self,
        _cfg: &GeminiConfig,
        prompt: &str,
        model: &str,
        continuation: Option<&ConversationContext>,
    ) -> Result<ChatReply, DomainError> {
        if let Some(ctx) = continuation {
            if ctx.conversation_id == "c_deleted_old" {
                return Err(DomainError::Upstream(
                    "Gemini Web processSession error: 400 INVALID_ARGUMENT: deleted thread"
                        .to_string(),
                ));
            }
            return Ok(ChatReply {
                text: format!("Continued {}: {prompt}", ctx.conversation_id),
                conversation_id: Some(ctx.conversation_id.clone()),
                response_id: Some("r_cont_2".to_string()),
                candidate_id: Some("rc_cont_2".to_string()),
                model: model.to_string(),
            });
        }
        Ok(ChatReply {
            text: format!("New thread reply: {prompt}"),
            conversation_id: Some("c_fresh_new".to_string()),
            response_id: Some("r_new_1".to_string()),
            candidate_id: Some("rc_new_1".to_string()),
            model: model.to_string(),
        })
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
fn thread_mode_auto_recovers_deleted_old_thread_while_new_and_continue_behave_strictly() {
    let repo = Arc::new(InMemoryTaskRepository::new());
    let service = GeminiWebService::new(repo, Arc::new(DeletedThreadClient));

    // 1. Auto mode (default): deleted old thread falls back to a brand-new thread automatically.
    let auto_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/custom/gemini-web/v1/chat/completions",
            "body": json!({
                "prompt": "Resume after deletion",
                "conversation_id": "c_deleted_old",
                "thread_mode": "auto"
            }).to_string()
        }),
        &service,
    );
    assert_eq!(auto_resp["status"], 200);
    let auto_body: serde_json::Value =
        serde_json::from_str(auto_resp["body"].as_str().unwrap_or("{}")).expect("json");
    assert_eq!(auto_body["conversation_id"], "c_fresh_new");
    assert_eq!(
        auto_body["choices"][0]["message"]["content"],
        "New thread reply: Resume after deletion"
    );

    // 2. Explicit new_thread / thread_mode=new ignores provided conversation_id.
    let new_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/custom/gemini-web/v1/chat/completions",
            "body": json!({
                "prompt": "Force fresh",
                "conversation_id": "c_alive_123",
                "new_thread": true
            }).to_string()
        }),
        &service,
    );
    assert_eq!(new_resp["status"], 200);
    let new_body: serde_json::Value =
        serde_json::from_str(new_resp["body"].as_str().unwrap_or("{}")).expect("json");
    assert_eq!(new_body["conversation_id"], "c_fresh_new");

    // 3. Strict continue mode rejects missing conversation_id (400) and does NOT fall back when deleted.
    let missing_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/custom/gemini-web/v1/chat/completions",
            "body": json!({
                "prompt": "Need old id",
                "thread_mode": "continue"
            }).to_string()
        }),
        &service,
    );
    assert_eq!(missing_resp["status"], 400);

    let strict_deleted_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/custom/gemini-web/v1/chat/completions",
            "body": json!({
                "prompt": "Must stay in old thread",
                "conversation_id": "c_deleted_old",
                "thread_mode": "continue"
            }).to_string()
        }),
        &service,
    );
    assert_eq!(strict_deleted_resp["status"], 502);
}
