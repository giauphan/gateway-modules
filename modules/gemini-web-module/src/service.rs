//! Application Layer: `GeminiWebService` Use-Cases & Orchestration.

use crate::domain::{
    extract_candidate_id_from_metadata, merge_candidate_id_into_metadata, ConversationContext,
    ConversationSummary, ConversationTurn, CreateTaskInput, DomainError, GeminiConfig, GeminiTask,
    HarImportSummary, TaskStatus, UpdateTaskInput, DEFAULT_MODEL,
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
        let continuation = self.resolve_continuation(&task)?;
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
        match self
            .client
            .send_prompt(&cfg, &task.prompt, &task.model, continuation.as_ref())
        {
            Ok(reply) => {
                let metadata_json = merge_candidate_id_into_metadata(
                    &task.metadata_json,
                    reply.candidate_id.as_deref(),
                );
                self.repo.update_task(
                    &task.id,
                    &UpdateTaskInput {
                        status: Some(TaskStatus::Completed.as_str().to_string()),
                        conversation_id: reply.conversation_id.or(task.conversation_id),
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
        let created = self.create_task(&CreateTaskInput {
            title: None,
            prompt: prompt.to_string(),
            model: model.map(str::to_string),
            conversation_id: conversation_id.map(str::to_string),
            authuser: None,
            metadata_json: None,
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
        self.client.list_conversations(&cfg, limit)
    }

    pub fn get_conversation(
        &self,
        conversation_id: &str,
        limit: usize,
    ) -> Result<Vec<ConversationTurn>, DomainError> {
        let cfg = self.repo.load_config();
        self.client.get_conversation(&cfg, conversation_id, limit)
    }
}
