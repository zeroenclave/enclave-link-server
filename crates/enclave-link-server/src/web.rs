//! The admin page: static files embedded in the binary.

use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Response};

const INDEX: &str = include_str!("../web/index.html");
const APP_JS: &str = include_str!("../web/app.js");
const APP_CSS: &str = include_str!("../web/app.css");
/// The current app icon, the same files the website uses.
const ICON: &[u8] = include_bytes!("../web/icon.png");
const FAVICON: &[u8] = include_bytes!("../web/favicon.png");

fn file(body: impl IntoResponse, kind: &'static str) -> Response {
    (
        [(header::CONTENT_TYPE, HeaderValue::from_static(kind))],
        body,
    )
        .into_response()
}

pub async fn index() -> Response {
    file(INDEX, "text/html; charset=utf-8")
}

pub async fn app_js() -> Response {
    file(APP_JS, "text/javascript; charset=utf-8")
}

pub async fn app_css() -> Response {
    file(APP_CSS, "text/css; charset=utf-8")
}

pub async fn icon() -> Response {
    file(ICON, "image/png")
}

pub async fn favicon() -> Response {
    file(FAVICON, "image/png")
}
