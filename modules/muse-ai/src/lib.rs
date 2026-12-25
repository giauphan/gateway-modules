//! Standalone `muse-ai` module for `gateway-modules` and `toolcase-gateway`.
#![forbid(unsafe_code)]

pub mod config;
pub mod features;
pub mod http;
pub mod providers;
pub mod runtime;
pub mod standalone;
pub mod test_helpers;

pub use providers::museai;
