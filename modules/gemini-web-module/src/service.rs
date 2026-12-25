//! Application Layer: `GeminiWebService` Use-Cases & Orchestration.

use crate::bootstrap::{extract_bootstrap_from_app_html, parse_session_input};
use crate::domain::{
    extract_candidate_id_from_metadata, extract_sapisid_from_cookie,
    extract_thread_mode_from_metadata, merge_candidate_id_into_metadata,
    merge_thread_mode_into_metadata, ConversationContext, ConversationSummary, ConversationTurn,
    CreateTaskInput, DomainError, GeminiConfig, GeminiTask, HarImportSummary,
    SessionBootstrapResult, TaskStatus, ThreadMode, UpdateTaskInput, DEFAULT_MODEL,
};
use crate::har::{parse_har_file, parse_har_str};
use crate::ports::{GeminiClientPort, TaskRepository};
use std::path::Path;
use std::sync::Arc;

/// Application service coordinating `task` table persistence, HAR ingestion, and Gemini Web RPCs.
pub struct GeminiWebService {
    repo: Arc<dyn TaskRepository>,
    client: Arc<dyn GeminiClientPort>,
}

impl GeminiWebService {
    pub fn new(repo: Arc<dyn TaskRepository>, client: Arc<dyn GeminiClientPort>) -> Self {
        Self { repo, client }
    }

    pub fn load_config(&self) -> GeminiConfig {
        self.repo.load_config()
    }

    pub fn save_config(&self, cfg: &GeminiConfig) -> Result<(), DomainError> {
        self.repo.save_config(cfg)
    }

    pub fn create_task(&self, input: &CreateTaskInput) -> Result<GeminiTask, DomainError> {
        let cfg = self.repo.load_config();
        let model = if cfg.default_model.trim().is_empty() {
            DEFAULT_MODEL
        } else {
            cfg.default_model.trim()
        };
        self.repo.create_task(input, model, cfg.authuser)
    }

    pub fn get_task(&self, id: &str) -> Result<GeminiTask, DomainError> {
        self.repo.get_task(id)
    }

    pub fn list_tasks(
        &self,
        status: Option<&str>,
        limit: usize,
    ) -> Result<Vec<GeminiTask>, DomainError> {
        let parsed_status = match status {
            Some(s) if !s.trim().is_empty() => Some(TaskStatus::parse(s)?),
            _ => None,
        };
        self.repo.list_tasks(parsed_status, limit)
    }

    pub fn update_task(
        &self,
        id: &str,
        patch: &UpdateTaskInput,
    ) -> Result<GeminiTask, DomainError> {
        self.repo.update_task(id, patch)
    }

    pub fn cancel_task(&self, id: &str) -> Result<GeminiTask, DomainError> {
        self.repo.update_task(
            id,
            &UpdateTaskInput {
                status: Some(TaskStatus::Cancelled.as_str().to_string()),
                ..Default::default()
            },
        )
    }

    pub fn delete_task(&self, id: &str) -> Result<bool, DomainError> {
        self.repo.delete_task(id)
    }

    pub fn count_tasks(&self) -> Result<usize, DomainError> {
        self.repo.count_tasks()
    }

    fn persist_refreshed_session_if_any(&self) -> Option<i64> {
        let refreshed = self.client.take_refreshed_session()?;
        let mut stored = self.repo.load_config();
        let mut changed = false;
        if !refreshed.at_token.trim().is_empty() && refreshed.at_token != stored.at_token {
            stored.at_token = refreshed.at_token;
            changed = true;
        }
        if !refreshed.build_label.trim().is_empty() && refreshed.build_label != stored.build_label {
            stored.build_label = refreshed.build_label;
            changed = true;
        }
        if changed {
            let _ = self.repo.save_config(&stored);
        }
        Some(refreshed.authuser)
    }

    fn resolve_continuation(
        &self,
        task: &GeminiTask,
    ) -> Result<Option<ConversationContext>, DomainError> {
        let Some(cid) = task
            .conversation_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Ok(None);
        };
        if let Some(ctx) = self.repo.find_latest_conversation_context(cid)? {
            return Ok(Some(ctx));
        }
        let meta_cand = extract_candidate_id_from_metadata(&task.metadata_json);
        Ok(ConversationContext::new(
            cid,
            task.response_id.as_deref(),
            meta_cand.as_deref(),
        ))
    }

    /// Executes an existing task by ID against `GeminiClientPort` and updates its row in `task`.
    pub fn run_task(&self, id: &str) -> Result<GeminiTask, DomainError> {
        let task = self.repo.get_task(id)?;
        let thread_mode = extract_thread_mode_from_metadata(&task.metadata_json);
        let continuation = match thread_mode {
            ThreadMode::New => None,
            ThreadMode::Continue => {
                let ctx = self.resolve_continuation(&task)?;
                if ctx.is_none() {
                    return Err(DomainError::Validation(
                        "thread_mode 'continue' requires a non-empty conversation_id".to_string(),
                    ));
                }
                ctx
            }
            ThreadMode::Auto => self.resolve_continuation(&task)?,
        };
        self.repo.update_task(
            &task.id,
            &UpdateTaskInput {
                status: Some(TaskStatus::Running.as_str().to_string()),
                result_text: Some(String::new()),
                error_message: Some(String::new()),
                ..Default::default()
            },
        )?;

        let mut cfg = self.repo.load_config();
        cfg.authuser = task.authuser;
        let mut fell_back_to_new_thread = false;
        let outcome =
            match self
                .client
                .send_prompt(&cfg, &task.prompt, &task.model, continuation.as_ref())
            {
                Ok(reply) => Ok(reply),
                Err(DomainError::Upstream(_))
                    if continuation.is_some() && thread_mode == ThreadMode::Auto =>
                {
                    // Old thread may have been deleted on Gemini Web; automatically retry as a new thread.
                    fell_back_to_new_thread = true;
                    self.client
                        .send_prompt(&cfg, &task.prompt, &task.model, None)
                }
                Err(err) => Err(err),
            };
        let refreshed_authuser = self.persist_refreshed_session_if_any();
        match outcome {
            Ok(reply) => {
                let metadata_json = merge_candidate_id_into_metadata(
                    &task.metadata_json,
                    reply.candidate_id.as_deref(),
                );
                let next_conversation_id =
                    if fell_back_to_new_thread || thread_mode == ThreadMode::New {
                        reply.conversation_id
                    } else {
                        reply.conversation_id.or(task.conversation_id)
                    };
                self.repo.update_task(
                    &task.id,
                    &UpdateTaskInput {
                        status: Some(TaskStatus::Completed.as_str().to_string()),
                        authuser: refreshed_authuser,
                        conversation_id: next_conversation_id,
                        response_id: reply.response_id,
                        result_text: Some(reply.text),
                        error_message: Some(String::new()),
                        metadata_json: Some(metadata_json),
                        ..Default::default()
                    },
                )
            }
            Err(err) => self.repo.update_task(
                &task.id,
                &UpdateTaskInput {
                    status: Some(TaskStatus::Failed.as_str().to_string()),
                    result_text: Some(String::new()),
                    error_message: Some(err.to_string()),
                    ..Default::default()
                },
            ),
        }
    }

    /// Creates a task and immediately executes it against Gemini Web.
    pub fn send_prompt(
        &self,
        prompt: &str,
        model: Option<&str>,
        conversation_id: Option<&str>,
    ) -> Result<GeminiTask, DomainError> {
        self.send_prompt_with_mode(prompt, model, conversation_id, ThreadMode::Auto)
    }

    /// Creates a task with explicit `ThreadMode` (`auto` | `new` | `continue`) and executes it.
    pub fn send_prompt_with_mode(
        &self,
        prompt: &str,
        model: Option<&str>,
        conversation_id: Option<&str>,
        thread_mode: ThreadMode,
    ) -> Result<GeminiTask, DomainError> {
        let effective_conv_id = match thread_mode {
            ThreadMode::New => None,
            ThreadMode::Auto | ThreadMode::Continue => conversation_id
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
        };
        if thread_mode == ThreadMode::Continue && effective_conv_id.is_none() {
            return Err(DomainError::Validation(
                "thread_mode 'continue' requires a non-empty conversation_id".to_string(),
            ));
        }
        let metadata_json = if thread_mode == ThreadMode::Auto {
            None
        } else {
            Some(merge_thread_mode_into_metadata("{}", thread_mode))
        };
        let created = self.create_task(&CreateTaskInput {
            title: None,
            prompt: prompt.to_string(),
            model: model.map(str::to_string),
            conversation_id: effective_conv_id,
            authuser: None,
            metadata_json,
        })?;
        self.run_task(&created.id)
    }

    /// Imports a `.har` file from disk, persists extracted session config, and idempotently seeds `task` rows.
    pub fn import_har(
        &self,
        har_path: &Path,
        seed_tasks: bool,
    ) -> Result<HarImportSummary, DomainError> {
        let current_cfg = self.repo.load_config();
        let (new_cfg, summary) = parse_har_file(har_path, &current_cfg)?;
        self.apply_imported_har(&new_cfg, summary, seed_tasks)
    }

    /// Imports raw `.har` JSON content uploaded from a browser or Gateway HAR dropzone.
    pub fn import_har_str(
        &self,
        raw_har_json: &str,
        seed_tasks: bool,
    ) -> Result<HarImportSummary, DomainError> {
        let current_cfg = self.repo.load_config();
        let (new_cfg, summary) = parse_har_str(raw_har_json, &current_cfg)?;
        self.apply_imported_har(&new_cfg, summary, seed_tasks)
    }

    fn apply_imported_har(
        &self,
        new_cfg: &GeminiConfig,
        mut summary: HarImportSummary,
        seed_tasks: bool,
    ) -> Result<HarImportSummary, DomainError> {
        self.repo.save_config(new_cfg)?;
        if seed_tasks {
            for turn in &summary.captured_turns {
                let prompt = if turn.prompt.trim().is_empty() {
                    format!("HAR turn {}", turn.conversation_id)
                } else {
                    turn.prompt.trim().to_string()
                };
                if self.repo.has_matching_turn(
                    &turn.conversation_id,
                    turn.response_id.as_deref(),
                    &prompt,
                )? {
                    continue;
                }
                let metadata_json = merge_candidate_id_into_metadata(
                    "{\"source\":\"har_import\"}",
                    turn.candidate_id.as_deref(),
                );
                let created = self.repo.create_task(
                    &CreateTaskInput {
                        title: turn.title.clone(),
                        prompt,
                        model: turn.model.clone(),
                        conversation_id: Some(turn.conversation_id.clone()),
                        authuser: Some(new_cfg.authuser),
                        metadata_json: Some(metadata_json),
                    },
                    &new_cfg.default_model,
                    new_cfg.authuser,
                )?;
                let completed = self.repo.update_task(
                    &created.id,
                    &UpdateTaskInput {
                        status: Some(TaskStatus::Completed.as_str().to_string()),
                        response_id: turn.response_id.clone(),
                        result_text: Some(turn.response_text.clone()),
                        ..Default::default()
                    },
                )?;
                summary.seeded_task_ids.push(completed.id);
            }
        }
        Ok(summary)
    }

    pub fn list_conversations(
        &self,
        limit: usize,
    ) -> Result<Vec<ConversationSummary>, DomainError> {
        let cfg = self.repo.load_config();
        let res = self.client.list_conversations(&cfg, limit);
        let _ = self.persist_refreshed_session_if_any();
        res
    }

    pub fn get_conversation(
        &self,
        conversation_id: &str,
        limit: usize,
    ) -> Result<Vec<ConversationTurn>, DomainError> {
        let cfg = self.repo.load_config();
        let res = self.client.get_conversation(&cfg, conversation_id, limit);
        let _ = self.persist_refreshed_session_if_any();
        res
    }

    /// 1-step session setup: parses Cookie / Copy-as-cURL / Netscape cookies.txt,
    /// optionally fetches `/app` live to auto-extract `SNlM0e` (`at_token`), `cfb2h` (`build_label`),
    /// and verifies login state, then persists config to SQLite.
    pub fn bootstrap_session(
        &self,
        raw_input: Option<&str>,
        authuser_override: Option<i64>,
        verify_live: bool,
    ) -> Result<SessionBootstrapResult, DomainError> {
        let mut cfg = self.repo.load_config();
        let mut source = "existing".to_string();
        let mut explicit_authuser = authuser_override.is_some();

        if let Some(raw) = raw_input.map(str::trim).filter(|s| !s.is_empty()) {
            let parsed = parse_session_input(raw)?;
            source = parsed.source;
            if let Some(cookie) = parsed.cookie {
                cfg.cookie = cookie;
                cfg.sapisid = extract_sapisid_from_cookie(&cfg.cookie).unwrap_or_default();
            }
            if let Some(u) = parsed.authuser {
                cfg.authuser = u;
                explicit_authuser = true;
            }
            if let Some(at) = parsed.at_token {
                cfg.at_token = at;
            }
            if let Some(key) = parsed.api_key {
                cfg.api_key = key;
            }
            if let Some(bl) = parsed.build_label {
                cfg.build_label = bl;
            }
        }
        if let Some(u) = authuser_override {
            cfg.authuser = u;
        }
        if cfg.cookie.trim().is_empty() {
            return Err(DomainError::Validation(
                "No session cookie configured. Paste a Cookie header, Copy-as-cURL command, or Netscape cookies.txt."
                    .to_string(),
            ));
        }

        let mut authenticated = !cfg.at_token.trim().is_empty();
        let mut email = None;
        let message = if verify_live {
            let html = self.client.fetch_app_page(&cfg)?;
            let mut info = extract_bootstrap_from_app_html(&html);
            // Single-account Google sessions 302-redirect /u/2/app to /app (empty body under max_redirects=0).
            // When no explicit authuser was supplied, automatically fall back to authuser=0 (/app).
            if !info.authenticated && !explicit_authuser && cfg.authuser != 0 {
                let mut root_cfg = cfg.clone();
                root_cfg.authuser = 0;
                if let Ok(root_html) = self.client.fetch_app_page(&root_cfg) {
                    let root_info = extract_bootstrap_from_app_html(&root_html);
                    if root_info.authenticated || root_info.build_label.is_some() {
                        cfg.authuser = 0;
                        info = root_info;
                    }
                }
            }
            if let Some(at) = info.at_token {
                cfg.at_token = at;
            }
            if let Some(bl) = info.build_label {
                cfg.build_label = bl;
            }
            if cfg.api_key.trim().is_empty() {
                if let Some(key) = info.api_key {
                    cfg.api_key = key;
                }
            }
            authenticated = info.authenticated;
            email = info.email;
            if authenticated {
                match email.as_deref() {
                    Some(addr) => format!(
                        "Authenticated as {addr} (SNlM0e & build label refreshed automatically)"
                    ),
                    None => "Authenticated session verified (SNlM0e & build label refreshed)"
                        .to_string(),
                }
            } else {
                "Cookie saved, but Google returned a logged-out page (no SNlM0e). Please copy a fresh cookie from an active Gemini tab."
                    .to_string()
            }
        } else {
            "Session input parsed and saved (live verification skipped)".to_string()
        };

        self.repo.save_config(&cfg)?;
        Ok(SessionBootstrapResult {
            ok: true,
            authenticated,
            email,
            authuser: cfg.authuser,
            cookie_configured: !cfg.cookie.trim().is_empty(),
            at_token_configured: !cfg.at_token.trim().is_empty(),
            api_key_configured: !cfg.api_key.trim().is_empty(),
            build_label: cfg.build_label,
            source,
            message,
        })
    }
}
