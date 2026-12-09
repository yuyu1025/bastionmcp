use std::collections::HashSet;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header},
    response::{
        IntoResponse, Response,
        sse::{Event, KeepAlive, Sse},
    },
    routing::post,
};
use futures_util::stream;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::approval::ApprovalHub;
use crate::error::BastionError;
use crate::mcp::tools::{dispatch_tool, list_tool_definitions};

const MCP_PROTOCOL_VERSION: &str = "2025-03-26";
const HEADER_MCP_SESSION_ID: &str = "mcp-session-id";

#[derive(Clone)]
pub struct McpState {
    pub hub: Arc<ApprovalHub>,
    sessions: Arc<RwLock<HashSet<String>>>,
}

impl McpState {
    pub fn new(hub: Arc<ApprovalHub>) -> Self {
        Self {
            hub,
            sessions: Arc::new(RwLock::new(HashSet::new())),
        }
    }
}

pub fn mcp_router(hub: Arc<ApprovalHub>) -> Router {
    let state = McpState::new(hub);
    Router::new()
        .route(
            "/mcp",
            post(handle_mcp_post)
                .get(handle_mcp_get)
                .delete(handle_mcp_delete),
        )
        .with_state(state)
}

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    jsonrpc: String,
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Serialize)]
struct JsonRpcResponse {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<JsonRpcError>,
}

#[derive(Debug, Serialize)]
struct JsonRpcError {
    code: i32,
    message: String,
}

impl JsonRpcResponse {
    fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: Some(result),
            error: None,
        }
    }

    fn err(id: Value, code: i32, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
            }),
        }
    }
}

#[derive(Debug, Deserialize)]
struct ToolCallParams {
    name: String,
    #[serde(default)]
    arguments: Value,
}

async fn handle_mcp_post(
    State(state): State<McpState>,
    headers: HeaderMap,
    Json(req): Json<JsonRpcRequest>,
) -> std::result::Result<Response, BastionError> {
    verify_mcp_auth(&state.hub, &headers)?;
    verify_origin(&state.hub, &headers)?;

    if req.jsonrpc != "2.0" {
        return Ok(Json(JsonRpcResponse::err(
            req.id.unwrap_or(Value::Null),
            -32600,
            "Invalid Request: jsonrpc must be '2.0'",
        ))
        .into_response());
    }

    // Notifications (no `id`) receive 202 Accepted with empty body per MCP Streamable HTTP spec
    let Some(req_id) = req.id else {
        return Ok(StatusCode::ACCEPTED.into_response());
    };

    let mut extra_session_id: Option<String> = None;

    let rpc_resp = match req.method.as_str() {
        "initialize" => {
            let sid = Uuid::now_v7().simple().to_string();
            state.sessions.write().await.insert(sid.clone());
            extra_session_id = Some(sid);

            let client_ver = req
                .params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or(MCP_PROTOCOL_VERSION);
            let negotiated = if matches!(client_ver, "2024-11-05" | "2025-03-26" | "2025-06-18") {
                client_ver
            } else {
                MCP_PROTOCOL_VERSION
            };

            JsonRpcResponse::ok(
                req_id,
                json!({
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "tools": {
                            "listChanged": false
                        }
                    },
                    "serverInfo": {
                        "name": "bastion-mcp",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }),
            )
        }
        "ping" => JsonRpcResponse::ok(req_id, json!({})),
        "tools/list" => JsonRpcResponse::ok(
            req_id,
            json!({
                "tools": list_tool_definitions()
            }),
        ),
        "tools/call" => match serde_json::from_value::<ToolCallParams>(req.params) {
            Ok(params) => {
                let res = dispatch_tool(&state.hub, &params.name, params.arguments).await;
                JsonRpcResponse::ok(req_id, serde_json::to_value(res).unwrap_or_default())
            }
            Err(e) => JsonRpcResponse::err(req_id, -32602, format!("Invalid params: {e}")),
        },
        other => JsonRpcResponse::err(req_id, -32601, format!("Method not found: {other}")),
    };

    let wants_sse_only = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|a| a.contains("text/event-stream") && !a.contains("application/json") && !a.contains("*/*"));

    let mut response = if wants_sse_only {
        let payload = serde_json::to_string(&rpc_resp).unwrap_or_default();
        let ev = Event::default().event("message").data(payload);
        let s = stream::once(async move { Ok::<Event, Infallible>(ev) });
        Sse::new(s).into_response()
    } else {
        Json(rpc_resp).into_response()
    };

    if let Some(sid) = extra_session_id
        && let Ok(val) = HeaderValue::from_str(&sid)
    {
        response
            .headers_mut()
            .insert(HeaderName::from_static(HEADER_MCP_SESSION_ID), val);
    }

    Ok(response)
}

async fn handle_mcp_get(
    State(state): State<McpState>,
    headers: HeaderMap,
) -> std::result::Result<Response, BastionError> {
    verify_mcp_auth(&state.hub, &headers)?;
    verify_origin(&state.hub, &headers)?;

    if let Some(sid) = headers
        .get(HEADER_MCP_SESSION_ID)
        .and_then(|v| v.to_str().ok())
        && !state.sessions.read().await.contains(sid)
    {
        return Err(BastionError::NotFound("unknown Mcp-Session-Id".into()));
    }

    // Keep-alive SSE notification channel for MCP Streamable HTTP clients
    let s = stream::pending::<std::result::Result<Event, Infallible>>();
    let sse = Sse::new(s).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(20))
            .text("keepalive"),
    );
    Ok(sse.into_response())
}

async fn handle_mcp_delete(
    State(state): State<McpState>,
    headers: HeaderMap,
) -> std::result::Result<StatusCode, BastionError> {
    verify_mcp_auth(&state.hub, &headers)?;
    verify_origin(&state.hub, &headers)?;

    if let Some(sid) = headers
        .get(HEADER_MCP_SESSION_ID)
        .and_then(|v| v.to_str().ok())
    {
        state.sessions.write().await.remove(sid);
    }
    Ok(StatusCode::NO_CONTENT)
}

fn verify_mcp_auth(hub: &ApprovalHub, headers: &HeaderMap) -> std::result::Result<(), BastionError> {
    let expected = hub.config().bastion.server.mcp_bearer_token.as_bytes();
    let Some(auth_val) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return Err(BastionError::Unauthorized("missing Authorization header".into()));
    };

    let Some(token) = auth_val.strip_prefix("Bearer ") else {
        return Err(BastionError::Unauthorized("expected Bearer token".into()));
    };

    let provided = token.as_bytes();
    if provided.len() == expected.len() && bool::from(provided.ct_eq(expected)) {
        Ok(())
    } else {
        Err(BastionError::Unauthorized("invalid MCP bearer token".into()))
    }
}

fn verify_origin(hub: &ApprovalHub, headers: &HeaderMap) -> std::result::Result<(), BastionError> {
    let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
        // Non-browser clients (CLI, server-to-server) omit Origin
        return Ok(());
    };
    let origin_trimmed = origin.trim_end_matches('/');
    let ext = hub
        .config()
        .bastion
        .server
        .external_url
        .trim_end_matches('/');

    if origin_trimmed.eq_ignore_ascii_case(ext)
        || origin_trimmed.starts_with("http://localhost:")
        || origin_trimmed.starts_with("http://127.0.0.1:")
        || hub
            .config()
            .bastion
            .server
            .allowed_origins
            .iter()
            .any(|o| o.trim_end_matches('/').eq_ignore_ascii_case(origin_trimmed))
    {
        return Ok(());
    }

    Err(BastionError::Forbidden(format!(
        "Origin '{origin}' is not allowed"
    )))
}
