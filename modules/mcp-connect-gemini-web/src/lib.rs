//! Native Rust MCP Streamable HTTP bridge wrapping Antigravity CLI (`agy`)
//! for Google Gemini Web Connected Apps & Toolcase Gateway.

pub mod cleanup;
pub mod cmd_guard;
pub mod cmd_guard_readonly;
pub mod domain;
pub mod files;
pub mod handlers;
pub mod http_server;
pub mod mcp_schemas;
pub mod ports;
pub mod runner;
pub mod secret;
pub mod service;
pub mod service_formatters;
pub mod tunnel;
pub mod ui;
