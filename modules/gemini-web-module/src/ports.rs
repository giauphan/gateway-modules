//! Clean Architecture Ports (Inbound & Outbound Trait Boundaries).

use crate::domain::{
    ChatReply, ConversationSummary, ConversationTurn, CreateTaskInput, DomainError, GeminiConfig,
    GeminiTask, TaskStatus, UpdateTaskInput,
};

/// Outbound persistence port for the module's `task` table and runtime config.
pub trait TaskRepository: Send + Sync {
    fn create_task(
        &self,
        input: &CreateTaskInput,
        default_model: &str,
        default_authuser: i64,
    ) -> Result<GeminiTask, DomainError>;
    fn get_task(&self, id: &str) -> Result<GeminiTask, DomainError>;
    fn list_tasks(
        &self,
        status: Option<TaskStatus>,
        limit: usize,
    ) -> Result<Vec<GeminiTask>, DomainError>;
    fn update_task(&self, id: &str, patch: &UpdateTaskInput) -> Result<GeminiTask, DomainError>;
    fn delete_task(&self, id: &str) -> Result<bool, DomainError>;
    fn count_tasks(&self) -> Result<usize, DomainError>;

    fn load_config(&self) -> GeminiConfig;
    fn save_config(&self, cfg: &GeminiConfig) -> Result<(), DomainError>;
}

/// Outbound Gemini Web client port (`batchexecute` + `processSession`).
pub trait GeminiClientPort: Send + Sync {
    fn send_prompt(
        &self,
        cfg: &GeminiConfig,
        prompt: &str,
        model: &str,
        conversation_id: Option<&str>,
    ) -> Result<ChatReply, DomainError>;

    fn list_conversations(
        &self,
        cfg: &GeminiConfig,
        limit: usize,
    ) -> Result<Vec<ConversationSummary>, DomainError>;

    fn get_conversation(
        &self,
        cfg: &GeminiConfig,
        conversation_id: &str,
        limit: usize,
    ) -> Result<Vec<ConversationTurn>, DomainError>;
}
