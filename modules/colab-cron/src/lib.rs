//! Colab CI/CD & Cron Orchestrator (`colab-cron`).
//!
//! Clean Architecture & Domain-Driven Design layout:
//! - `domain`: Pure cron parser, DAG validator, matrix expander, Colab fleet & SSRF rules.
//! - `ports`: Inbound/outbound boundary traits (`ClusterStoragePort`, `WorkerPushDispatchPort`, `ClockPort`).
//! - `service`: Application use cases (scheduler tick, DAG progression, multi-Colab failover, `.ipynb` gen).
//! - `storage`: Atomic file persistence & SQLite WAL cluster storage.
//! - `transport`: `ureq` push client, HMAC-SHA256 webhook verifier, native HTTP/1.1 listener.
//! - `handlers`, `mcp`, `rpc`, `ui`: Interface adapters for stdio-stream, MCP tools, and dashboard.

pub mod domain;
pub mod handlers;
pub mod mcp;
pub mod ports;
pub mod rpc;
pub mod service;
pub mod storage;
pub mod transport;
pub mod ui;

pub use domain::*;
pub use ports::*;
pub use service::*;
