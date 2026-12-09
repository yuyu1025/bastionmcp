use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{
        IntoResponse, Response,
        sse::{Event, KeepAlive, Sse},
    },
    routing::{get, patch, post},
};
use futures_util::StreamExt;
use serde::Deserialize;
use serde_json::json;
use tokio_stream::wrappers::BroadcastStream;

use crate::approval::ApprovalHub;
use crate::config::ApprovalMode;
use crate::error::{BastionError, Result};
use crate::storage::{AuditQuery, NewPushSubscription, TicketStatus};
use crate::web::auth::{
    WebAuthStore, build_clear_session_cookie, build_session_cookie, extract_session_cookie,
    verify_password,
};

#[derive(Clone)]
struct WebApiState {
    hub: Arc<ApprovalHub>,
    auth: Arc<WebAuthStore>,
}

pub fn api_router(hub: Arc<ApprovalHub>) -> Router {
    let state = WebApiState {
        hub,
        auth: Arc::new(WebAuthStore::new()),
    };

    Router::new()
        .route("/api/health", get(health))
        .route("/api/auth/login", post(login))
        .route("/api/auth/logout", post(logout))
        .route("/api/auth/me", get(me))
        .route("/api/events", get(events_sse))
        .route("/api/approvals", get(list_approvals))
        .route("/api/approvals/{id}/approve", post(approve_ticket))
        .route("/api/approvals/{id}/reject", post(reject_ticket))
        .route("/api/hosts", get(list_hosts))
        .route("/api/hosts/{id}/mode", patch(update_host_mode))
        .route("/api/hosts/{id}/reset", post(reset_host_session))
        .route("/api/audit", get(list_audit))
        .route("/api/push/vapid-public-key", get(vapid_public_key))
        .route(
            "/api/push/subscribe",
            post(subscribe_push).delete(unsubscribe_push),
        )
        .with_state(state)
}

async fn health() -> impl IntoResponse {
    Json(json!({
        "status": "ok",
        "service": "bastion-mcp",
        "version": env!("CARGO_PKG_VERSION")
    }))
}

#[derive(Deserialize)]
struct LoginReq {
    password: String,
}

async fn login(
    State(state): State<WebApiState>,
    headers: HeaderMap,
    Json(req): Json<LoginReq>,
) -> Result<Response> {
    let client_key = headers
        .get("x-forwarded-for")
        .or_else(|| headers.get("cf-connecting-ip"))
        .and_then(|v| v.to_str().ok())
        .unwrap_or("direct")
        .to_string();

    state.auth.check_rate_limit(&client_key).await?;

    let expected_hash = &state.hub.config().bastion.server.web_admin_password_hash;
    if !verify_password(&req.password, expected_hash) {
        state.auth.record_failure(&client_key).await;
        return Err(BastionError::Unauthorized("invalid password".into()));
    }

    state.auth.clear_failures(&client_key).await;
    let token = state.auth.create_session().await;
    let secure = state.hub.config().bastion.server.is_https_external()
        && headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .is_none_or(|h| !h.starts_with("127.0.0.1") && !h.starts_with("localhost"));

    let mut resp = Json(json!({ "authenticated": true })).into_response();
    resp.headers_mut()
        .insert(header::SET_COOKIE, build_session_cookie(&token, secure));
    Ok(resp)
}

async fn logout(State(state): State<WebApiState>, headers: HeaderMap) -> Response {
    if let Some(tok) = extract_session_cookie(&headers) {
        state.auth.remove_session(&tok).await;
    }
    let secure = state.hub.config().bastion.server.is_https_external();
    let mut resp = StatusCode::NO_CONTENT.into_response();
    resp.headers_mut()
        .insert(header::SET_COOKIE, build_clear_session_cookie(secure));
    resp
}

async fn me(State(state): State<WebApiState>, headers: HeaderMap) -> impl IntoResponse {
    let authenticated = state.auth.is_authenticated(&headers).await;
    Json(json!({
        "authenticated": authenticated,
        "web_push_enabled": state.hub.web_push().is_enabled(),
        "grace_window_mins": state.hub.config().bastion.execution.grace_window_mins,
    }))
}

async fn events_sse(
    State(state): State<WebApiState>,
    headers: HeaderMap,
) -> Result<Sse<impl futures_util::Stream<Item = std::result::Result<Event, Infallible>>>> {
    state.auth.require_auth(&headers).await?;
    let rx = state.hub.subscribe_events();
    let stream = BroadcastStream::new(rx).filter_map(|item| async move {
        match item {
            Ok(ev) => {
                let data = serde_json::to_string(&ev).ok()?;
                Some(Ok(Event::default().event("hub").data(data)))
            }
            Err(_) => None,
        }
    });

    Ok(Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("ping"),
    ))
}

#[derive(Deserialize)]
struct ApprovalsParams {
    status: Option<String>,
    limit: Option<i64>,
}

async fn list_approvals(
    State(state): State<WebApiState>,
    headers: HeaderMap,
    Query(q): Query<ApprovalsParams>,
) -> Result<impl IntoResponse> {
    state.auth.require_auth(&headers).await?;
    let _ = state.hub.reap_expired_once().await;

    let filter = match q.status.as_deref() {
        Some("pending") => Some(TicketStatus::Pending),
        Some("completed") => Some(TicketStatus::Completed),
        Some("rejected") => Some(TicketStatus::Rejected),
        Some("expired") => Some(TicketStatus::Expired),
        Some("failed") => Some(TicketStatus::Failed),
        _ => None,
    };
    let tickets = state
        .hub
        .store()
        .list_tickets(filter, q.limit.unwrap_or(100))
        .await?;
    Ok(Json(json!({ "tickets": tickets })))
}

#[derive(Deserialize, Default)]
struct ApproveBody {
    #[serde(default)]
    trust_15m: bool,
}

async fn approve_ticket(
    State(state): State<WebApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Option<Json<ApproveBody>>,
) -> Result<impl IntoResponse> {
    state.auth.require_auth(&headers).await?;
    let trust_15m = body.map(|b| b.trust_15m).unwrap_or(false);
    let ticket = state.hub.approve_ticket(&id, trust_15m).await?;
    Ok(Json(json!({ "ticket": ticket })))
}

async fn reject_ticket(
    State(state): State<WebApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse> {
    state.auth.require_auth(&headers).await?;
    let ticket = state.hub.reject_ticket(&id).await?;
    Ok(Json(json!({ "ticket": ticket })))
}

async fn list_hosts(
    State(state): State<WebApiState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    state.auth.require_auth(&headers).await?;
    let hosts = state.hub.list_hosts(None).await;
    Ok(Json(json!({ "hosts": hosts })))
}

#[derive(Deserialize)]
struct UpdateModeReq {
    approval_mode: ApprovalMode,
}

async fn update_host_mode(
    State(state): State<WebApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<UpdateModeReq>,
) -> Result<impl IntoResponse> {
    state.auth.require_auth(&headers).await?;
    let mode = state.hub.set_host_mode(&id, req.approval_mode).await?;
    Ok(Json(json!({ "host_id": id, "approval_mode": mode })))
}

async fn reset_host_session(
    State(state): State<WebApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse> {
    state.auth.require_auth(&headers).await?;
    let cwd = state.hub.reset_session(&id).await?;
    Ok(Json(json!({ "host_id": id, "cwd": cwd })))
}

#[derive(Deserialize)]
struct AuditParams {
    host_id: Option<String>,
    decision: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
}

async fn list_audit(
    State(state): State<WebApiState>,
    headers: HeaderMap,
    Query(q): Query<AuditParams>,
) -> Result<impl IntoResponse> {
    state.auth.require_auth(&headers).await?;
    let logs = state
        .hub
        .list_audit(&AuditQuery {
            host_id: q.host_id.filter(|s| !s.is_empty()),
            decision: q.decision.filter(|s| !s.is_empty()),
            limit: q.limit.unwrap_or(50),
            offset: q.offset.unwrap_or(0),
        })
        .await?;
    Ok(Json(json!({ "logs": logs })))
}

async fn vapid_public_key(
    State(state): State<WebApiState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    state.auth.require_auth(&headers).await?;
    Ok(Json(json!({
        "enabled": state.hub.web_push().is_enabled(),
        "public_key": state.hub.web_push().public_key(),
    })))
}

async fn subscribe_push(
    State(state): State<WebApiState>,
    headers: HeaderMap,
    Json(mut sub): Json<NewPushSubscription>,
) -> Result<impl IntoResponse> {
    state.auth.require_auth(&headers).await?;
    if sub.endpoint.trim().is_empty() || sub.p256dh.trim().is_empty() || sub.auth.trim().is_empty()
    {
        return Err(BastionError::BadRequest(
            "endpoint, p256dh, and auth are required".into(),
        ));
    }
    if sub.user_agent.is_none() {
        sub.user_agent = headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(String::from);
    }
    state.hub.store().upsert_push_subscription(&sub).await?;
    Ok((StatusCode::CREATED, Json(json!({ "subscribed": true }))))
}

#[derive(Deserialize)]
struct UnsubscribeReq {
    endpoint: String,
}

async fn unsubscribe_push(
    State(state): State<WebApiState>,
    headers: HeaderMap,
    Json(req): Json<UnsubscribeReq>,
) -> Result<impl IntoResponse> {
    state.auth.require_auth(&headers).await?;
    let removed = state
        .hub
        .store()
        .delete_push_subscription(&req.endpoint)
        .await?;
    Ok(Json(json!({ "removed": removed > 0 })))
}
