//! Storage adapter for persistence, consumed tracking, and distributed handoff leases.
//!
//! Enforces Clean Architecture layer separation and file size limits through submodules.

pub mod file;
pub mod in_memory;
pub mod lock;
pub mod merge;
// Facade for the pure rules in `crate::domain::handoff_reservation`.
pub mod reservation;
pub mod sqlite;

pub use file::{resolve_state_dir, try_resolve_state_dir, FileStorageAdapter};
pub use in_memory::InMemoryStorageAdapter;
pub use lock::ProcessFileLock;
pub use merge::merge_candidate_entry;
pub use sqlite::SqliteStorageAdapter;

#[cfg(test)]
mod tests;
