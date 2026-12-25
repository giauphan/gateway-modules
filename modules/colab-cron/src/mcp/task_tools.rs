//! MCP Task Tool Dispatchers & Tool Schema Registry (`create_task`, `list_tasks`, `run_task`, ...).

use crate::domain::{ColabTask, DomainError, TaskStatus};
use crate::handlers::tasks::{create_task_from_json, list_tasks_from_json, update_task_from_json};
use crate::mcp::{make_mcp_err, make_mcp_ok};
use crate::service::ColabCronService;
use serde_json::{json, Value};

fn format_task_mcp(res: Result<ColabTask, DomainError>) -> Value {
    match res {
        Ok(task) => {
            let is_failed = task.status == TaskStatus::Failed;
            let mut out = make_mcp_ok(&serde_json::to_value(&task).unwrap_or_else(|_| json!({})));
            if is_failed {
                if let Some(obj) = out.as_object_mut() {
                    obj.insert("isError".to_string(), Value::Bool(true));
                }
            }
            out
        }
        Err(e) => make_mcp_err(&e.to_string()),
    }
}

pub(super) fn dispatch_task_tools(
    clean_tool: &str,
    arguments: &Value,
    service: &ColabCronService,
) -> Option<Value> {
    let id_arg = || {
        arguments
            .get("id")
            .or_else(|| arguments.get("task_id"))
            .and_then(Value::as_str)
            .unwrap_or("")
    };
    Some(match clean_tool {
        "create_task" => format_task_mcp(create_task_from_json(arguments, service)),
        "list_tasks" => match list_tasks_from_json(arguments, service) {
            Ok(val) => make_mcp_ok(&val),
            Err(e) => make_mcp_err(&e.to_string()),
        },
        "get_task" => format_task_mcp(service.get_task(id_arg())),
        "update_task_status" | "update_task" => {
            format_task_mcp(update_task_from_json(arguments, service))
        }
        "delete_task" => {
            let id = id_arg();
            match service.delete_task(id) {
                Ok(deleted) => make_mcp_ok(&json!({ "id": id, "deleted": deleted })),
                Err(e) => make_mcp_err(&e.to_string()),
            }
        }
        "run_task" => format_task_mcp(service.run_task(id_arg())),
        "cancel_task" => format_task_mcp(service.cancel_task(id_arg())),
        _ => return None,
    })
}

#[must_use]
pub fn get_task_mcp_tools_schema() -> Vec<Value> {
    vec![
        json!({
            "name": "create_task",
            "description": "Create a new Colab task in mod_colab_cron__task (ad-hoc shell/Python command or bound pipeline_id).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "title": { "type": "string" },
                    "command": { "type": "string", "description": "Shell/Python command to execute on Colab worker (alias: prompt)" },
                    "pipeline_id": { "type": "string", "description": "Optional pipeline ID to trigger" },
                    "required_gpu": { "type": "string", "enum": ["CPU", "T4", "L4", "V100", "A100", "TPU_V2"] },
                    "run_immediately": { "type": "boolean" }
                }
            }
        }),
        json!({
            "name": "list_tasks",
            "description": "List tasks from the SQLite 'task' table (mod_colab_cron__task).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "status": { "type": "string" },
                    "limit": { "type": "integer" }
                }
            }
        }),
        json!({
            "name": "get_task",
            "description": "Get a single Colab task by ID from mod_colab_cron__task.",
            "inputSchema": {
                "type": "object",
                "properties": { "id": { "type": "string" } },
                "required": ["id"]
            }
        }),
        json!({
            "name": "update_task_status",
            "description": "Update a Colab task's status, title, command, GPU requirement, or output fields.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": { "type": "string" },
                    "status": { "type": "string" },
                    "title": { "type": "string" },
                    "command": { "type": "string" },
                    "required_gpu": { "type": "string" },
                    "result_text": { "type": "string" },
                    "error_message": { "type": "string" }
                },
                "required": ["id"]
            }
        }),
        json!({
            "name": "delete_task",
            "description": "Delete a Colab task by ID from mod_colab_cron__task.",
            "inputSchema": {
                "type": "object",
                "properties": { "id": { "type": "string" } },
                "required": ["id"]
            }
        }),
        json!({
            "name": "run_task",
            "description": "Dispatch a Colab task onto the Google Colab worker fleet and link its PipelineRun.",
            "inputSchema": {
                "type": "object",
                "properties": { "id": { "type": "string" } },
                "required": ["id"]
            }
        }),
    ]
}
