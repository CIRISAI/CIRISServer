//! 0.6: routes a client may still call whose 0.5 implementation writes or
//! reads what persist 62 retired. Each answers one named refusal (501, with a
//! `reason_id`), not a store error and not a bare 404, so a client can say
//! plainly that the act is not available on this node yet.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};

/// A router answering `reason_id` (501) on each `(path, method)`.
#[must_use]
pub fn router(routes: &[(&'static str, &'static str)], reason_id: &'static str, text: &'static str) -> Router {
    let answer = move || async move { refusal(reason_id, text) };
    let mut r = Router::new();
    for (path, method) in routes {
        r = match *method {
            "get" => r.route(path, axum::routing::get(answer)),
            "delete" => r.route(path, axum::routing::delete(answer)),
            _ => r.route(path, axum::routing::post(answer)),
        };
    }
    r
}

fn refusal(reason_id: &'static str, text: &'static str) -> Response {
    (
        StatusCode::NOT_IMPLEMENTED,
        Json(serde_json::json!({ "error": text, "reason_id": reason_id, "detail": text })),
    )
        .into_response()
}
