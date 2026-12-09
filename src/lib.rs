pub mod approval;
pub mod config;
pub mod error;
pub mod mcp;
pub mod policy;
pub mod session;
pub mod storage;
pub mod web;

use std::sync::Arc;

use axum::Router;
use tower_http::trace::TraceLayer;

use crate::approval::{ApprovalHub, WebPushService};
use crate::config::AppConfig;
use crate::error::Result;
use crate::policy::{AstAnalyzer, PolicyEvaluator, Redactor};
use crate::session::{RemoteExecutor, SshSessionManager};
use crate::storage::SqliteStore;

pub fn build_hub(
    config: Arc<AppConfig>,
    store: SqliteStore,
    executor: Arc<dyn RemoteExecutor>,
) -> Result<Arc<ApprovalHub>> {
    let analyzer = AstAnalyzer::from_config(&config.policies.rules)?;
    let evaluator = PolicyEvaluator::new(analyzer);
    let redactor = Redactor::from_config(&config.policies.redaction)?;
    let web_push = WebPushService::from_config(&config.bastion.web_push)?;

    Ok(ApprovalHub::new(
        config, store, executor, evaluator, redactor, web_push,
    ))
}

pub fn build_router(hub: Arc<ApprovalHub>) -> Router {
    Router::new()
        .merge(mcp::mcp_router(Arc::clone(&hub)))
        .merge(web::web_router(hub))
        .layer(TraceLayer::new_for_http())
}

pub async fn build_default_app(config: AppConfig) -> Result<(Arc<ApprovalHub>, Router)> {
    let store = SqliteStore::connect(&config.bastion.storage.sqlite_path).await?;
    let recovered = store.recover_inflight_on_startup(chrono::Utc::now()).await?;
    if recovered > 0 {
        tracing::warn!(recovered = recovered, "marked orphaned in-flight approval tickets as failed");
    }

    let config = Arc::new(config);
    let executor: Arc<dyn RemoteExecutor> = Arc::new(SshSessionManager::new(&config.hosts));
    let hub = build_hub(config, store, executor)?;
    let router = build_router(Arc::clone(&hub));
    Ok((hub, router))
}
