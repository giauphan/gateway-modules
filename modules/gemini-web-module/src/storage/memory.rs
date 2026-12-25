//! In-memory repository for deterministic unit tests.

use crate::domain::{
    extract_candidate_id_from_metadata, normalize_opt_str, ConversationContext, CreateTaskInput,
    DomainError, GeminiConfig, GeminiTask, TaskId, TaskStatus, UpdateTaskInput,
};
use crate::ports::TaskRepository;
use std::sync::Mutex;

#[derive(Default)]
pub struct InMemoryTaskRepository {
    tasks: Mutex<Vec<GeminiTask>>,
    config: Mutex<GeminiConfig>,
}

impl InMemoryTaskRepository {
    pub fn new() -> Self {
        Self::default()
    }
}

impl TaskRepository for InMemoryTaskRepository {
    fn create_task(
        &self,
        input: &CreateTaskInput,
        default_model: &str,
        default_authuser: i64,
    ) -> Result<GeminiTask, DomainError> {
        let task = GeminiTask::from_create_input(input, default_model, default_authuser)?;
        let mut guard = self
            .tasks
            .lock()
            .map_err(|_| DomainError::Storage("Mutex poisoned".to_string()))?;
        guard.push(task.clone());
        Ok(task)
    }

    fn get_task(&self, id: &str) -> Result<GeminiTask, DomainError> {
        let valid = TaskId::parse(id)?;
        let guard = self
            .tasks
            .lock()
            .map_err(|_| DomainError::Storage("Mutex poisoned".to_string()))?;
        guard
            .iter()
            .find(|t| t.id == valid.as_str())
            .cloned()
            .ok_or_else(|| DomainError::NotFound(format!("Task '{}' not found", valid.as_str())))
    }

    fn list_tasks(
        &self,
        status: Option<TaskStatus>,
        limit: usize,
    ) -> Result<Vec<GeminiTask>, DomainError> {
        let guard = self
            .tasks
            .lock()
            .map_err(|_| DomainError::Storage("Mutex poisoned".to_string()))?;
        Ok(guard
            .iter()
            .rev()
            .filter(|t| status.is_none_or(|st| t.status == st))
            .take(limit.clamp(1, 500))
            .cloned()
            .collect())
    }

    fn update_task(&self, id: &str, patch: &UpdateTaskInput) -> Result<GeminiTask, DomainError> {
        let valid = TaskId::parse(id)?;
        let mut guard = self
            .tasks
            .lock()
            .map_err(|_| DomainError::Storage("Mutex poisoned".to_string()))?;
        let task = guard
            .iter_mut()
            .find(|t| t.id == valid.as_str())
            .ok_or_else(|| DomainError::NotFound(format!("Task '{}' not found", valid.as_str())))?;
        task.apply_patch(patch)?;
        Ok(task.clone())
    }

    fn delete_task(&self, id: &str) -> Result<bool, DomainError> {
        let valid = TaskId::parse(id)?;
        let mut guard = self
            .tasks
            .lock()
            .map_err(|_| DomainError::Storage("Mutex poisoned".to_string()))?;
        let before = guard.len();
        guard.retain(|t| t.id != valid.as_str());
        Ok(guard.len() < before)
    }

    fn count_tasks(&self) -> Result<usize, DomainError> {
        let guard = self
            .tasks
            .lock()
            .map_err(|_| DomainError::Storage("Mutex poisoned".to_string()))?;
        Ok(guard.len())
    }

    fn has_matching_turn(
        &self,
        conversation_id: &str,
        response_id: Option<&str>,
        prompt: &str,
    ) -> Result<bool, DomainError> {
        let Some(cid) = normalize_opt_str(Some(conversation_id)) else {
            return Ok(false);
        };
        let resp_id = normalize_opt_str(response_id);
        let trimmed_prompt = prompt.trim();
        let guard = self
            .tasks
            .lock()
            .map_err(|_| DomainError::Storage("Mutex poisoned".to_string()))?;
        let exists = if let Some(ref rid) = resp_id {
            guard.iter().any(|t| {
                t.conversation_id.as_deref() == Some(cid.as_str())
                    && t.response_id.as_deref() == Some(rid.as_str())
            })
        } else {
            guard.iter().any(|t| {
                t.conversation_id.as_deref() == Some(cid.as_str()) && t.prompt == trimmed_prompt
            })
        };
        Ok(exists)
    }

    fn find_latest_conversation_context(
        &self,
        conversation_id: &str,
    ) -> Result<Option<ConversationContext>, DomainError> {
        let Some(cid) = normalize_opt_str(Some(conversation_id)) else {
            return Ok(None);
        };
        let guard = self
            .tasks
            .lock()
            .map_err(|_| DomainError::Storage("Mutex poisoned".to_string()))?;
        let found = guard.iter().rev().find(|t| {
            t.status == TaskStatus::Completed && t.conversation_id.as_deref() == Some(cid.as_str())
        });
        Ok(found.and_then(|t| {
            let cand = extract_candidate_id_from_metadata(&t.metadata_json);
            ConversationContext::new(&cid, t.response_id.as_deref(), cand.as_deref())
        }))
    }

    fn load_config(&self) -> GeminiConfig {
        self.config.lock().map(|c| c.clone()).unwrap_or_default()
    }

    fn save_config(&self, cfg: &GeminiConfig) -> Result<(), DomainError> {
        cfg.validate()?;
        let mut guard = self
            .config
            .lock()
            .map_err(|_| DomainError::Storage("Mutex poisoned".to_string()))?;
        *guard = cfg.clone();
        Ok(())
    }
}
