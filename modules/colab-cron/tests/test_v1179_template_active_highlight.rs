//! Regression tests for `colab-cron` v1.17.9 template active-highlight and preview state.

use colab_cron::handlers::handle_request;
use colab_cron::ports::{NoopDispatcher, SystemClock};
use colab_cron::service::ColabCronService;
use colab_cron::storage::SqliteClusterStorage;
use serde_json::json;
use std::error::Error;
use std::sync::Arc;

fn make_ui_service() -> Result<(ColabCronService, std::path::PathBuf), Box<dyn Error>> {
    let dir = std::env::temp_dir().join(format!("colab_ui_v1179_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir)?;
    let db_path = dir.join("test.db");
    let storage = Arc::new(SqliteClusterStorage::open(&db_path, &dir)?);
    let noop = Arc::new(NoopDispatcher);
    let svc = ColabCronService::new(storage, Arc::clone(&noop) as _, noop, Arc::new(SystemClock))?;
    Ok((svc, dir))
}

#[test]
fn test_v1179_template_buttons_render_active_highlight_and_preview_banner(
) -> Result<(), Box<dyn Error>> {
    let (svc, dir) = make_ui_service()?;
    let resp = handle_request(
        &json!({ "method": "GET", "path": "/ui?tab=accounts" }),
        &svc,
    );
    if resp["status"] != 200 {
        return Err(format!("unexpected status: {}", resp["status"]).into());
    }
    let html = resp["body"].as_str().ok_or("missing dashboard html body")?;

    for marker in [
        "button.tmpl-btn.active",
        "id=\"ghr-templates-bar\"",
        "id=\"ghr-tmpl-org_cpu\"",
        "id=\"ghr-tmpl-rust_cpu\"",
        "id=\"ghr-tmpl-android_cpu\"",
        "id=\"ghr-tmpl-gpu_t4\"",
        "data-ghr-tmpl=\"org_cpu\"",
        "aria-pressed=\"false\"",
        "applyGhRunnerTemplate('org_cpu')",
        "id=\"ghr-template-preview\"",
        "id=\"ghr-options-details\"",
        "syncGhRunnerTemplateHighlight",
        "toggleGhRunnerOptionsDrawer()",
        "onGhRunnerRepoManualInput()",
        "id=\"pipe-preset-rust_ci\"",
        "id=\"pipe-preset-gpu_ml\"",
        "syncPipelinePresetHighlight",
    ] {
        if !html.contains(marker) {
            let _ = std::fs::remove_dir_all(&dir);
            return Err(format!("missing v1.17.9 template UI marker: {marker}").into());
        }
    }

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
