//! In-memory repository for deterministic unit tests.

use crate::domain::{
    derive_title_from_prompt, now_iso_or_epoch, CreateTaskInput, DomainError, GeminiConfig,
    GeminiTask, TaskId, TaskStatus, UpdateTaskInput,
};
use crate::ports::TaskRepository;
use std::sync::Mutex;
use uuid::Uuid;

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
        let prompt = input.prompt.trim();
        if prompt.is_empty() {
            return Err(DomainError::Validation(
                "Prompt cannot be empty".to_string(),
            ));
        }
        let now = now_iso_or_epoch();
        let task = GeminiTask {
            id: format!("task_{}", Uuid::new_v4().simple()),
            title: input
                .title
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| derive_title_from_prompt(prompt)),
            prompt: prompt.to_string(),
            model: input
                .model
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(default_model)
                .to_string(),
            status: TaskStatus::Pending,
            conversation_id: input.conversation_id.clone(),
            response_id: None,
            result_text: None,
            error_message: None,
            authuser: input.authuser.unwrap_or(default_authuser),
            metadata_json: input
                .metadata_json
                .clone()
                .unwrap_or_else(|| "{}".to_string()),
            created_at: now.clone(),
            updated_at: now,
        };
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
        if let Some(ref st) = patch.status {
            task.status = TaskStatus::parse(st)?;
        }
        if let Some(ref title) = patch.title {
            task.title = title.clone();
        }
        if let Some(ref cid) = patch.conversation_id {
            task.conversation_id = Some(cid.clone());
        }
        if let Some(ref rid) = patch.response_id {
            task.response_id = Some(rid.clone());
        }
        if let Some(ref res) = patch.result_text {
            task.result_text = Some(res.clone());
        }
        if let Some(ref err) = patch.error_message {
            task.error_message = Some(err.clone());
        }
        if let Some(ref meta) = patch.metadata_json {
            task.metadata_json = meta.clone();
        }
        task.updated_at = now_iso_or_epoch();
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

    fn load_config(&self) -> GeminiConfig {
        self.config.lock().map(|c| c.clone()).unwrap_or_default()
    }

    fn save_config(&self, cfg: &GeminiConfig) -> Result<(), DomainError> {
        let mut guard = self
            .config
            .lock()
            .map_err(|_| DomainError::Storage("Mutex poisoned".to_string()))?;
        *guard = cfg.clone();
        Ok(())
    }
}
