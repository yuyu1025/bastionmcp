pub mod api;
pub mod assets;
pub mod auth;

use std::sync::Arc;

use axum::Router;

use crate::approval::ApprovalHub;

pub fn web_router(hub: Arc<ApprovalHub>) -> Router {
    api::api_router(hub).fallback(assets::serve_embedded_asset)
}
