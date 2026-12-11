//! Interface Adapters: Diagnostic Chat Completions & Models Endpoints.

use crate::rpc::make_json_resp;
use crate::service::ColabCronService;
use serde_json::{json, Value};

#[must_use]
pub fn handle_models() -> Value {
    make_json_resp(
        200,
        &json!({
            "object": "list",
            "data": [{
                "id": "colab-cron-orchestrator",
                "object": "model",
                "owned_by": "colab-cron",
                "version": env!("CARGO_PKG_VERSION")
            }]
        }),
    )
}

#[must_use]
pub fn handle_chat_completions(body: &Value, service: &ColabCronService) -> Value {
    let model = body
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or("colab-cron-orchestrator");
    let metrics = service.get_metrics().unwrap_or_default();
    let summary = format!(
        "Colab CI/CD & Cron Orchestrator v{}: {} workers ({} online, {} busy, {} cooldown, {} offline), {} pipelines, {} cronjobs ({} enabled), {} active runs, {} queued jobs.",
        env!("CARGO_PKG_VERSION"),
        metrics.total_workers,
        metrics.online_workers,
        metrics.busy_workers,
        metrics.cooldown_workers,
        metrics.offline_workers,
        metrics.total_pipelines,
        metrics.total_cron_jobs,
        metrics.enabled_cron_jobs,
        metrics.active_runs,
        metrics.queued_jobs
    );

    make_json_resp(
        200,
        &json!({
            "id": "chatcmpl-colab-cron",
            "object": "chat.completion",
            "model": model,
            "choices": [{
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": summary
                },
                "finish_reason": "stop"
            }]
        }),
    )
}
