//! Interface Adapters: CI/CD Pipeline & Cronjob Route Handlers.

use crate::domain::{
    CronExpression, CronJobId, DomainError, OverlapPolicy, Pipeline, PipelineId, TriggerSource,
};
use crate::rpc::{domain_error_resp, extract_request_body, make_error_resp, make_json_resp};
use crate::service::scheduler_ops::UpsertCronInput;
use crate::service::ColabCronService;
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub fn handle_upsert_pipeline(req: &Value, service: &ColabCronService) -> Value {
    let body = match extract_request_body(req) {
        Ok(b) => b,
        Err(e) => return make_error_resp(400, &e),
    };
    match upsert_pipeline_from_json(&body, service) {
        Ok(p) => make_json_resp(200, &json!({ "status": "ok", "pipeline": p })),
        Err(e) => domain_error_resp(&e),
    }
}

/// Parses and validates a JSON pipeline payload and stores it.
///
/// # Errors
/// Returns `DomainError` if JSON is malformed, DAG is invalid, or persistence fails.
pub fn upsert_pipeline_from_json(
    body: &Value,
    service: &ColabCronService,
) -> Result<Pipeline, DomainError> {
    let mut normalized = body.clone();
    if let Some(obj) = normalized.as_object_mut() {
        obj.entry("created_at").or_insert_with(|| json!(0));
        obj.entry("updated_at").or_insert_with(|| json!(0));
    }
    let pipeline: Pipeline = serde_json::from_value(normalized)
        .map_err(|e| DomainError::Validation(format!("invalid pipeline payload: {e}")))?;
    service.upsert_pipeline(pipeline)
}

pub fn handle_list_pipelines(service: &ColabCronService) -> Value {
    match service.list_pipelines() {
        Ok(list) => make_json_resp(200, &json!({ "count": list.len(), "pipelines": list })),
        Err(e) => domain_error_resp(&e),
    }
}

pub fn handle_delete_pipeline(req: &Value, service: &ColabCronService) -> Value {
    let body = match extract_request_body(req) {
        Ok(b) => b,
        Err(e) => return make_error_resp(400, &e),
    };
    let id = body
        .get("pipeline_id")
        .or_else(|| body.get("id"))
        .and_then(Value::as_str)
        .unwrap_or("");
    match service.delete_pipeline(id) {
        Ok(()) => make_json_resp(200, &json!({ "status": "deleted", "pipeline_id": id })),
        Err(e) => domain_error_resp(&e),
    }
}

pub fn handle_trigger_pipeline(req: &Value, service: &ColabCronService) -> Value {
    let body = match extract_request_body(req) {
        Ok(b) => b,
        Err(e) => return make_error_resp(400, &e),
    };
    let pid = body
        .get("pipeline_id")
        .or_else(|| body.get("id"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let branch = body
        .get("branch")
        .and_then(Value::as_str)
        .map(str::to_string);
    let commit_sha = body
        .get("commit_sha")
        .and_then(Value::as_str)
        .map(str::to_string);
    let inputs = parse_string_map(body.get("inputs"));
    let actor = body
        .get("actor")
        .and_then(Value::as_str)
        .unwrap_or("api")
        .to_string();

    match service.trigger_pipeline(pid, TriggerSource::Manual { actor }, branch, commit_sha, inputs)
    {
        Ok(run) => make_json_resp(200, &json!({ "status": "triggered", "run": run })),
        Err(e) => domain_error_resp(&e),
    }
}

pub fn handle_upsert_cron(req: &Value, service: &ColabCronService) -> Value {
    let body = match extract_request_body(req) {
        Ok(b) => b,
        Err(e) => return make_error_resp(400, &e),
    };
    match upsert_cron_from_json(&body, service) {
        Ok(cron) => make_json_resp(200, &json!({ "status": "ok", "cron_job": cron })),
        Err(e) => domain_error_resp(&e),
    }
}

/// Parses and validates a JSON cronjob payload and stores it.
///
/// # Errors
/// Returns `DomainError` on invalid cron syntax, missing pipeline, or storage failure.
pub fn upsert_cron_from_json(
    body: &Value,
    service: &ColabCronService,
) -> Result<crate::domain::CronJob, DomainError> {
    let id = CronJobId::parse(
        body.get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| DomainError::Validation("missing 'id'".to_string()))?,
    )?;
    let name = body
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or(id.as_str())
        .to_string();
    let pipeline_id = PipelineId::parse(
        body.get("pipeline_id")
            .and_then(Value::as_str)
            .ok_or_else(|| DomainError::Validation("missing 'pipeline_id'".to_string()))?,
    )?;
    let schedule = CronExpression::parse(
        body.get("schedule")
            .and_then(Value::as_str)
            .ok_or_else(|| DomainError::Validation("missing 'schedule'".to_string()))?,
    )?;
    let enabled = body
        .get("enabled")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let overlap_policy = body
        .get("overlap_policy")
        .and_then(|v| serde_json::from_value::<OverlapPolicy>(v.clone()).ok())
        .unwrap_or_default();
    let branch_override = body
        .get("branch_override")
        .and_then(Value::as_str)
        .map(str::to_string);
    let inputs = parse_string_map(body.get("inputs"));

    service.upsert_cron_job(UpsertCronInput {
        id,
        name,
        pipeline_id,
        schedule,
        enabled,
        overlap_policy,
        branch_override,
        inputs,
    })
}

pub fn handle_list_cron(service: &ColabCronService) -> Value {
    match service.list_cron_jobs() {
        Ok(jobs) => make_json_resp(200, &json!({ "count": jobs.len(), "cron_jobs": jobs })),
        Err(e) => domain_error_resp(&e),
    }
}

pub fn handle_toggle_cron(req: &Value, service: &ColabCronService) -> Value {
    let body = match extract_request_body(req) {
        Ok(b) => b,
        Err(e) => return make_error_resp(400, &e),
    };
    let cron_id = body
        .get("cron_id")
        .or_else(|| body.get("id"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let enabled = body
        .get("enabled")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    match service.toggle_cron_job(cron_id, enabled) {
        Ok(job) => make_json_resp(200, &json!({ "status": "ok", "cron_job": job })),
        Err(e) => domain_error_resp(&e),
    }
}

pub fn handle_delete_cron(req: &Value, service: &ColabCronService) -> Value {
    let body = match extract_request_body(req) {
        Ok(b) => b,
        Err(e) => return make_error_resp(400, &e),
    };
    let cron_id = body
        .get("cron_id")
        .or_else(|| body.get("id"))
        .and_then(Value::as_str)
        .unwrap_or("");
    match service.delete_cron_job(cron_id) {
        Ok(()) => make_json_resp(200, &json!({ "status": "deleted", "cron_id": cron_id })),
        Err(e) => domain_error_resp(&e),
    }
}

pub fn handle_evaluate_cron(req: &Value) -> Value {
    let body = match extract_request_body(req) {
        Ok(b) => b,
        Err(e) => return make_error_resp(400, &e),
    };
    let expr_str = body
        .get("expression")
        .and_then(Value::as_str)
        .unwrap_or("");
    let count = usize::try_from(body.get("count").and_then(Value::as_u64).unwrap_or(5))
        .unwrap_or(5)
        .clamp(1, 20);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());

    match CronExpression::parse(expr_str).and_then(|c| c.next_n_fires(now, count)) {
        Ok(epochs) => {
            let iso: Vec<String> = epochs
                .iter()
                .map(|&e| crate::domain::format_utc_iso8601(e))
                .collect();
            make_json_resp(
                200,
                &json!({
                    "valid": true,
                    "expression": expr_str,
                    "next_epochs": epochs,
                    "next_utc": iso
                }),
            )
        }
        Err(e) => domain_error_resp(&e),
    }
}

pub fn handle_tick(service: &ColabCronService) -> Value {
    match service.tick() {
        Ok(report) => make_json_resp(200, &json!({ "status": "ok", "report": report })),
        Err(e) => domain_error_resp(&e),
    }
}

fn parse_string_map(val: Option<&Value>) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    if let Some(obj) = val.and_then(Value::as_object) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                map.insert(k.clone(), s.to_string());
            } else if !v.is_null() {
                map.insert(k.clone(), v.to_string());
            }
        }
    }
    map
}
