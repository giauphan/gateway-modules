//! Clean Architecture Ports (Inbound & Outbound Trait Boundaries).

use crate::domain::{
    ChatReply, ConversationContext, ConversationSummary, ConversationTurn, CreateTaskInput,
    DomainError, GeminiConfig, GeminiTask, TaskStatus, UpdateTaskInput,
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

    /// Checks whether a captured turn already exists in the `task` table for idempotent HAR seeding.
    fn has_matching_turn(
        &self,
        conversation_id: &str,
        response_id: Option<&str>,
        prompt: &str,
    ) -> Result<bool, DomainError>;

    /// Looks up the most recent completed `(conversation_id, response_id, candidate_id)` tuple for continuation.
    fn find_latest_conversation_context(
        &self,
        conversation_id: &str,
    ) -> Result<Option<ConversationContext>, DomainError>;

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
        continuation: Option<&ConversationContext>,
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

    /// Fetches the Gemini Web `/app` HTML document to extract live `WIZ_global_data` tokens (`SNlM0e`, `cfb2h`, email).
    fn fetch_app_page(&self, _cfg: &GeminiConfig) -> Result<String, DomainError> {
        Err(DomainError::Upstream(
            "fetch_app_page is not supported by this client".to_string(),
        ))
    }

    /// Drains the most recent auto-refreshed `GeminiConfig` (`SNlM0e` `at_token`, `build_label`,
    /// or fallback `authuser`) captured during an upstream retry so the application service can
    /// persist it back to SQLite and avoid redundant `/app` HTML fetches on future requests.
    fn take_refreshed_session(&self) -> Option<GeminiConfig> {
        None
    }
}
