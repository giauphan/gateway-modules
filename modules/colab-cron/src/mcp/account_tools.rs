//! MCP Sub-Dispatcher for Colab Account, Runtime, OAuth, and GitHub Repo Link Tools.

use crate::domain::GpuType;
use crate::handlers::colab_accounts::{upsert_account_from_json, upsert_github_link_from_json};
use crate::mcp::{make_mcp_err, make_mcp_ok};
use crate::service::ColabCronService;
use serde_json::{json, Value};

pub(super) fn dispatch_account_and_github_tools(
    clean_tool: &str,
    arguments: &Value,
    service: &ColabCronService,
) -> Option<Value> {
    Some(match clean_tool {
        "upsert_colab_account" => match upsert_account_from_json(arguments, service) {
            Ok(acc) => make_mcp_ok(&json!({ "account": acc })),
            Err(e) => make_mcp_err(&e.to_string()),
        },
        "list_colab_accounts" => match service.list_colab_accounts() {
            Ok(accounts) => make_mcp_ok(&json!({ "count": accounts.len(), "accounts": accounts })),
            Err(e) => make_mcp_err(&e.to_string()),
        },
        "delete_colab_account" => {
            let id = arguments
                .get("account_id")
                .and_then(Value::as_str)
                .unwrap_or("");
            match service.delete_colab_account(id) {
                Ok(()) => make_mcp_ok(&json!({ "deleted": id })),
                Err(e) => make_mcp_err(&e.to_string()),
            }
        }
        "provision_colab_runtime" => {
            let account_id = arguments
                .get("account_id")
                .and_then(Value::as_str)
                .unwrap_or("");
            let gpu = arguments
                .get("gpu_type")
                .and_then(Value::as_str)
                .map(GpuType::parse_lossy);
            match service.provision_runtime_for_account(account_id, gpu) {
                Ok(rt) => make_mcp_ok(&json!({ "runtime": rt })),
                Err(e) => make_mcp_err(&e.to_string()),
            }
        }
        "list_colab_runtimes" => {
            let account_id = arguments
                .get("account_id")
                .and_then(Value::as_str)
                .unwrap_or("");
            match service.list_account_runtimes(account_id) {
                Ok(runtimes) => {
                    make_mcp_ok(&json!({ "count": runtimes.len(), "runtimes": runtimes }))
                }
                Err(e) => make_mcp_err(&e.to_string()),
            }
        }
        "delete_colab_runtime" => {
            let account_id = arguments
                .get("account_id")
                .and_then(Value::as_str)
                .unwrap_or("");
            let runtime_name = arguments
                .get("runtime_name")
                .and_then(Value::as_str)
                .unwrap_or("");
            match service.delete_account_runtime(account_id, runtime_name) {
                Ok(()) => make_mcp_ok(&json!({ "deleted": runtime_name })),
                Err(e) => make_mcp_err(&e.to_string()),
            }
        }
        "upsert_github_link" => match upsert_github_link_from_json(arguments, service) {
            Ok(link) => make_mcp_ok(&json!({ "github_link": link })),
            Err(e) => make_mcp_err(&e.to_string()),
        },
        "list_github_links" => match service.list_github_links() {
            Ok(links) => make_mcp_ok(&json!({ "count": links.len(), "github_links": links })),
            Err(e) => make_mcp_err(&e.to_string()),
        },
        "delete_github_link" => {
            let id = arguments
                .get("link_id")
                .and_then(Value::as_str)
                .unwrap_or("");
            match service.delete_github_link(id) {
                Ok(()) => make_mcp_ok(&json!({ "deleted": id })),
                Err(e) => make_mcp_err(&e.to_string()),
            }
        }
        _ => return dispatch_oauth_tools(clean_tool, arguments, service),
    })
}

fn dispatch_oauth_tools(
    clean_tool: &str,
    arguments: &Value,
    service: &ColabCronService,
) -> Option<Value> {
    Some(match clean_tool {
        "start_google_oauth_login" => {
            let account_id = arguments
                .get("account_id")
                .and_then(Value::as_str)
                .unwrap_or("acct-oauth-1");
            let redirect_uri = arguments
                .get("redirect_uri")
                .and_then(Value::as_str)
                .unwrap_or("http://127.0.0.1:3190/oauth/callback");
            let gpu = arguments
                .get("preferred_gpu")
                .and_then(Value::as_str)
                .map_or(GpuType::T4, GpuType::parse_lossy);
            match service.start_oauth_login(account_id, redirect_uri, gpu) {
                Ok(res) => make_mcp_ok(&json!({ "oauth": res })),
                Err(e) => make_mcp_err(&e.to_string()),
            }
        }
        "import_colab_cli_profiles" => match service.import_colab_cli_profiles() {
            Ok(accounts) => make_mcp_ok(&json!({ "count": accounts.len(), "accounts": accounts })),
            Err(e) => make_mcp_err(&e.to_string()),
        },
        "refresh_colab_account_token" => {
            let id = arguments
                .get("account_id")
                .and_then(Value::as_str)
                .unwrap_or("");
            match service.refresh_account_token(id) {
                Ok(acc) => make_mcp_ok(&json!({ "account": acc })),
                Err(e) => make_mcp_err(&e.to_string()),
            }
        }
        _ => return None,
    })
}
