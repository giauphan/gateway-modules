//! Native Safe-Rust Central Multi-Account Google Drive Storage & Quota Load-Balancer (`center-drive-storage`).

#![forbid(unsafe_code)]
#![allow(
    clippy::missing_errors_doc,
    clippy::module_name_repetitions,
    clippy::must_use_candidate,
    clippy::cast_precision_loss,
    clippy::struct_excessive_bools,
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::needless_pass_by_value
)]

pub mod crypto;
pub mod domain;
pub mod handlers;
pub mod http_server;
pub mod mcp;
pub mod multipart;
pub mod openapi;
pub mod ports;
pub mod rpc;
pub mod service;
pub mod storage;
pub mod transport;
pub mod ui;
