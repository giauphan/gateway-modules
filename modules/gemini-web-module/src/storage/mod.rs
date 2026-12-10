//! Infrastructure Persistence Layer: SQLite (`gateway.db` `mod_gemini_web_module__task`)
//! and In-Memory Test Repository.

mod memory;
mod sqlite;

pub use memory::InMemoryTaskRepository;
pub use sqlite::SqliteTaskRepository;
