use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::approval::ApprovalHub;
use crate::error::BastionError;

#[derive(Debug, Serialize)]
pub struct ToolDefinition {
    pub name: &'static str,
    pub description: &'static str,
    #[serde(rename = "inputSchema")]
    pub input_schema: Value,
}

#[derive(Debug, Serialize)]
pub struct CallToolResult {
    pub content: Vec<ToolContent>,
    #[serde(rename = "isError")]
    pub is_error: bool,
}

#[derive(Debug, Serialize)]
pub struct ToolContent {
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub text: String,
}

impl CallToolResult {
    pub fn ok_json<T: Serialize>(value: &T) -> Self {
        let text = serde_json::to_string_pretty(value).unwrap_or_else(|_| "{}".into());
        Self {
            content: vec![ToolContent { kind: "text", text }],
            is_error: false,
        }
    }

    pub fn err_message(msg: impl Into<String>) -> Self {
        let payload = json!({
            "error": msg.into(),
        });
        Self {
            content: vec![ToolContent {
                kind: "text",
                text: serde_json::to_string_pretty(&payload).unwrap_or_default(),
            }],
            is_error: true,
        }
    }
}

pub fn list_tool_definitions() -> Vec<ToolDefinition> {
    vec![
        ToolDefinition {
            name: "list_hosts",
            description: "列出当前堡垒机纳管的所有服务器节点、环境分级、标签、在线状态、审批模式及当前工作目录。",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "tag": {
                        "type": "string",
                        "description": "可选，按标签过滤服务器"
                    }
                },
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "exec_command",
            description: "在指定受管主机的持久化 tmux 终端会话中执行 Shell 命令。只读安全命令直接返回脱敏结果；写操作或高危变更会挂起并向管理员手机发送 Web Push 审批通知。",
            input_schema: json!({
                "type": "object",
                "required": ["host_id", "command", "reason"],
                "properties": {
                    "host_id": {
                        "type": "string",
                        "description": "目标服务器 ID（来自 list_hosts）"
                    },
                    "command": {
                        "type": "string",
                        "description": "待执行的 bash 命令"
                    },
                    "reason": {
                        "type": "string",
                        "description": "简明说明执行该命令的目的与预期影响，将直接展示在管理员的手机审批卡片上"
                    }
                },
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "check_approval",
            description: "查询指定审批工单的当前状态；若管理员已批准且命令执行完毕，返回脱敏后的输出与退出码。",
            input_schema: json!({
                "type": "object",
                "required": ["approval_id"],
                "properties": {
                    "approval_id": {
                        "type": "string",
                        "description": "exec_command 返回的 approval_id"
                    }
                },
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "read_file_chunk",
            description: "安全读取目标主机文本文件的指定行范围（受 denied_paths 与 realpath 限制，输出自动脱敏），适合查看大型日志或配置文件。",
            input_schema: json!({
                "type": "object",
                "required": ["host_id", "path"],
                "properties": {
                    "host_id": {
                        "type": "string",
                        "description": "目标服务器 ID"
                    },
                    "path": {
                        "type": "string",
                        "description": "目标文件绝对路径"
                    },
                    "start_line": {
                        "type": "integer",
                        "default": 1,
                        "description": "起始行号（负数表示从文件末尾倒数，如 -100 表示最后 100 行）"
                    },
                    "lines": {
                        "type": "integer",
                        "default": 100,
                        "minimum": 1,
                        "maximum": 300,
                        "description": "读取行数（最大 300 行）"
                    }
                },
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "reset_session",
            description: "重置指定主机的持久化 tmux 会话（清理卡死进程、重置工作目录与临时环境变量）。",
            input_schema: json!({
                "type": "object",
                "required": ["host_id"],
                "properties": {
                    "host_id": {
                        "type": "string",
                        "description": "目标服务器 ID"
                    }
                },
                "additionalProperties": false
            }),
        },
    ]
}

#[derive(Debug, Deserialize)]
struct ListHostsArgs {
    #[serde(default)]
    tag: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ExecCommandArgs {
    host_id: String,
    command: String,
    reason: String,
}

#[derive(Debug, Deserialize)]
struct CheckApprovalArgs {
    approval_id: String,
}

#[derive(Debug, Deserialize)]
struct ReadFileChunkArgs {
    host_id: String,
    path: String,
    #[serde(default = "default_start_line")]
    start_line: i64,
    #[serde(default = "default_lines")]
    lines: usize,
}

fn default_start_line() -> i64 {
    1
}

fn default_lines() -> usize {
    100
}

#[derive(Debug, Deserialize)]
struct ResetSessionArgs {
    host_id: String,
}

pub async fn dispatch_tool(
    hub: &Arc<ApprovalHub>,
    name: &str,
    arguments: Value,
) -> CallToolResult {
    let args = if arguments.is_null() {
        json!({})
    } else {
        arguments
    };

    match name {
        "list_hosts" => match serde_json::from_value::<ListHostsArgs>(args) {
            Ok(parsed) => {
                let hosts = hub.list_hosts(parsed.tag.as_deref()).await;
                CallToolResult::ok_json(&json!({ "hosts": hosts }))
            }
            Err(e) => CallToolResult::err_message(format!("invalid arguments for list_hosts: {e}")),
        },

        "exec_command" => match serde_json::from_value::<ExecCommandArgs>(args) {
            Ok(parsed) => match hub
                .submit_command(&parsed.host_id, &parsed.command, &parsed.reason)
                .await
            {
                Ok(submission) => CallToolResult::ok_json(&submission),
                Err(e) => err_to_tool_result(e),
            },
            Err(e) => {
                CallToolResult::err_message(format!("invalid arguments for exec_command: {e}"))
            }
        },

        "check_approval" => match serde_json::from_value::<CheckApprovalArgs>(args) {
            Ok(parsed) => match hub.check_approval(&parsed.approval_id).await {
                Ok(ticket) => CallToolResult::ok_json(&ticket),
                Err(e) => err_to_tool_result(e),
            },
            Err(e) => {
                CallToolResult::err_message(format!("invalid arguments for check_approval: {e}"))
            }
        },

        "read_file_chunk" => match serde_json::from_value::<ReadFileChunkArgs>(args) {
            Ok(parsed) => match hub
                .read_file_chunk(
                    &parsed.host_id,
                    &parsed.path,
                    parsed.start_line,
                    parsed.lines,
                )
                .await
            {
                Ok(chunk) => CallToolResult::ok_json(&chunk),
                Err(e) => err_to_tool_result(e),
            },
            Err(e) => {
                CallToolResult::err_message(format!("invalid arguments for read_file_chunk: {e}"))
            }
        },

        "reset_session" => match serde_json::from_value::<ResetSessionArgs>(args) {
            Ok(parsed) => match hub.reset_session(&parsed.host_id).await {
                Ok(cwd) => CallToolResult::ok_json(&json!({
                    "status": "reset",
                    "host_id": parsed.host_id,
                    "cwd": cwd
                })),
                Err(e) => err_to_tool_result(e),
            },
            Err(e) => {
                CallToolResult::err_message(format!("invalid arguments for reset_session: {e}"))
            }
        },

        _ => CallToolResult::err_message(format!("unknown tool '{name}'")),
    }
}

fn err_to_tool_result(err: BastionError) -> CallToolResult {
    CallToolResult::err_message(err.to_string())
}
