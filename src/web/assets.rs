use axum::{
    body::Body,
    http::{HeaderValue, StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use rust_embed::RustEmbed;

#[derive(RustEmbed)]
#[folder = "web-ui/dist/"]
struct WebUiAssets;

pub async fn serve_embedded_asset(uri: Uri) -> Response {
    let raw_path = uri.path().trim_start_matches('/');

    // Never shadow API or MCP routes with index.html fallback
    if raw_path.starts_with("api/") || raw_path == "api" || raw_path == "mcp" {
        return StatusCode::NOT_FOUND.into_response();
    }

    let candidate = if raw_path.is_empty() {
        "index.html"
    } else {
        raw_path
    };

    if let Some(file) = WebUiAssets::get(candidate) {
        return asset_response(candidate, file.data.into_owned());
    }

    // SPA client-side route fallback to index.html
    if let Some(index) = WebUiAssets::get("index.html") {
        return asset_response("index.html", index.data.into_owned());
    }

    (StatusCode::NOT_FOUND, "Web UI assets not embedded").into_response()
}

fn asset_response(path: &str, bytes: Vec<u8>) -> Response {
    let mime = mime_guess::from_path(path).first_or_octet_stream();
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, mime.as_ref());

    if path == "sw.js" {
        builder = builder
            .header(header::CACHE_CONTROL, "no-cache, no-store, must-revalidate")
            .header("service-worker-allowed", "/");
    } else if path == "index.html" || path == "manifest.json" {
        builder = builder.header(header::CACHE_CONTROL, "no-cache");
    } else if path.starts_with("assets/") {
        builder = builder.header(header::CACHE_CONTROL, "public, max-age=31536000, immutable");
    }

    builder
        .header("x-content-type-options", HeaderValue::from_static("nosniff"))
        .body(Body::from(bytes))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}
