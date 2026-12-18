//! Traffic Statistics & Savings HTTP/JSON-RPC Handlers.
//!
//! Clean Architecture: Interface Adapters.

use crate::ports::MetricsPort;
use crate::rpc::make_json_resp;
use crate::service::ProxyGuardService;
use serde_json::{json, Value};

pub fn handle_get_metrics(service: &ProxyGuardService) -> Value {
    service.reload_live_state();
    let metrics = service.get_metrics();
    let metered_upstream_bytes = metrics.reconciled_metered_upstream_bytes();
    let resi_upstream_bytes = metrics.residential_upstream_bytes();
    let static_upstream_bytes = metrics.static_unmetered_upstream_bytes();
    let static_requests = metrics.static_unmetered_requests();
    let (resi_bytes_tx, resi_bytes_rx) = metrics.residential_tx_rx_bytes();
    let resi_requests = metrics.residential_requests();
    let resi_bytes_saved = metrics.effective_resi_bytes_saved();
    let resi_blocked_requests = metrics.effective_resi_blocked_requests();
    let resi_data_reduction_percentage = metrics.resi_optimization_percentage();
    let resi_cost_saved_usd = metrics.resi_cost_saved_usd();
    let effective_upstream_bytes = metrics.effective_upstream_bytes_with_estimates();
    let total_bytes = resi_bytes_saved.saturating_add(effective_upstream_bytes);
    let gb_saved = (resi_bytes_saved as f64 / 1_073_741_824.0 * 10_000.0).round() / 10_000.0;
    let gb_resi_saved = gb_saved;
    let gb_upstream_used =
        (metered_upstream_bytes as f64 / 1_073_741_824.0 * 10_000.0).round() / 10_000.0;
    let gb_upstream_used_decimal =
        (metered_upstream_bytes as f64 / 1_000_000_000.0 * 10_000.0).round() / 10_000.0;
    let gb_resi_upstream_used =
        (resi_upstream_bytes as f64 / 1_073_741_824.0 * 10_000.0).round() / 10_000.0;
    let gb_static_upstream_used =
        (static_upstream_bytes as f64 / 1_073_741_824.0 * 10_000.0).round() / 10_000.0;
    let gb_resi_total_original = ((resi_bytes_saved.saturating_add(resi_upstream_bytes)) as f64
        / 1_073_741_824.0
        * 10_000.0)
        .round()
        / 10_000.0;
    let gb_estimated_unmetered =
        (metrics.estimated_unmetered_upstream_bytes as f64 / 1_073_741_824.0 * 10_000.0).round()
            / 10_000.0;
    let gb_total_original = (total_bytes as f64 / 1_073_741_824.0 * 10_000.0).round() / 10_000.0;
    let data_reduction_percentage = if total_bytes > 0 {
        ((resi_bytes_saved as f64 / total_bytes as f64) * 1000.0).round() / 10.0
    } else {
        0.0
    };
    let mut val = json!(metrics);
    if let Some(obj) = val.as_object_mut() {
        obj.insert(
            "metered_upstream_bytes".to_string(),
            json!(metered_upstream_bytes),
        );
        obj.insert("gb_saved".to_string(), json!(gb_saved));
        obj.insert("gb_resi_saved".to_string(), json!(gb_resi_saved));
        obj.insert("resi_bytes_saved".to_string(), json!(resi_bytes_saved));
        obj.insert(
            "resi_blocked_requests".to_string(),
            json!(resi_blocked_requests),
        );
        obj.insert(
            "resi_direct_bypassed_requests".to_string(),
            json!(metrics.direct_bypassed_requests),
        );
        obj.insert("resi_requests".to_string(), json!(resi_requests));
        obj.insert("resi_bytes_tx".to_string(), json!(resi_bytes_tx));
        obj.insert("resi_bytes_rx".to_string(), json!(resi_bytes_rx));
        obj.insert(
            "gb_resi_total_original".to_string(),
            json!(gb_resi_total_original),
        );
        obj.insert(
            "resi_data_reduction_percentage".to_string(),
            json!(resi_data_reduction_percentage),
        );
        obj.insert(
            "resi_cost_saved_usd".to_string(),
            json!(resi_cost_saved_usd),
        );
        obj.insert("resi_only_optimization".to_string(), json!(true));
        obj.insert("gb_upstream_used".to_string(), json!(gb_upstream_used));
        obj.insert(
            "gb_upstream_used_decimal".to_string(),
            json!(gb_upstream_used_decimal),
        );
        obj.insert(
            "resi_upstream_bytes".to_string(),
            json!(resi_upstream_bytes),
        );
        obj.insert(
            "gb_resi_upstream_used".to_string(),
            json!(gb_resi_upstream_used),
        );
        obj.insert(
            "static_upstream_bytes".to_string(),
            json!(static_upstream_bytes),
        );
        obj.insert(
            "gb_static_upstream_used".to_string(),
            json!(gb_static_upstream_used),
        );
        obj.insert("static_requests".to_string(), json!(static_requests));
        obj.insert(
            "gb_estimated_unmetered".to_string(),
            json!(gb_estimated_unmetered),
        );
        obj.insert("gb_total_original".to_string(), json!(gb_total_original));
        obj.insert(
            "data_reduction_percentage".to_string(),
            json!(data_reduction_percentage),
        );
    }
    make_json_resp(200, val)
}

pub fn handle_reset_metrics(service: &ProxyGuardService) -> Value {
    service.reset_metrics();
    make_json_resp(
        200,
        json!({ "status": "ok", "message": "Metrics reset to zero" }),
    )
}

pub fn handle_get_logs(query_val: &Value, service: &ProxyGuardService) -> Value {
    let limit = query_val
        .get("limit")
        .and_then(|v| {
            if let Some(n) = v.as_u64() {
                Some(n as usize)
            } else if let Some(s) = v.as_str() {
                s.parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(50);

    service.reload_live_state();
    let logs = service.get_request_logs(limit);
    let metrics = service.get_metrics();
    let total = metrics.total_requests;
    let blocked = metrics.blocked_requests;
    let reduction_pct = if total > 0 {
        (blocked as f64 / total as f64) * 100.0
    } else {
        0.0
    };

    make_json_resp(
        200,
        json!({
            "status": "ok",
            "request_reduction_percentage": (reduction_pct * 10.0).round() / 10.0,
            "total_requests": total,
            "blocked_requests": blocked,
            "forwarded_requests": metrics.forwarded_requests,
            "bytes_saved": metrics.effective_resi_bytes_saved(),
            "resi_bytes_saved": metrics.effective_resi_bytes_saved(),
            "resi_upstream_bytes": metrics.residential_upstream_bytes(),
            "resi_only_logs": true,
            "estimated_cost_saved_usd": metrics.resi_cost_saved_usd(),
            "logs_count": logs.len(),
            "logs": logs
        }),
    )
}

pub fn handle_clear_logs(service: &ProxyGuardService) -> Value {
    service.clear_request_logs();
    make_json_resp(
        200,
        json!({ "status": "ok", "message": "Request logs cleared" }),
    )
}

pub fn handle_get_debug_log_files(query_val: &Value, service: &ProxyGuardService) -> Value {
    let should_prune = query_val
        .get("prune")
        .and_then(|v| {
            v.as_bool().or_else(|| {
                v.as_str().map(|s| {
                    matches!(
                        s.trim().to_ascii_lowercase().as_str(),
                        "1" | "true" | "yes" | "on"
                    )
                })
            })
        })
        .unwrap_or(false);
    let pruned_count = if should_prune {
        service.prune_debug_logs()
    } else {
        0
    };
    let files = service.list_debug_log_files();
    let total_size_bytes: u64 = files.iter().map(|f| f.size_bytes).sum();
    let cfg = service.debug_log_config();
    make_json_resp(
        200,
        json!({
            "status": "ok",
            "config": cfg,
            "pruned_count": pruned_count,
            "files_count": files.len(),
            "total_size_bytes": total_size_bytes,
            "files": files
        }),
    )
}
