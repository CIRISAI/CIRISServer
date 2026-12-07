//! 0.6 rev 16: **no route panics.** The read API's backstop: a handler that
//! panics (a 0.6 rev1 `todo!` stub over a substrate API that is gone) answers
//! `501 {error, reason_id: "server.not_in_0_6"}` instead of resetting the
//! connection. The panic is still logged (the process panic hook and the line
//! below), so a stub reached in the field is named, not hidden.
//!
//! Routes a client depends on are ported, not left to this layer; see
//! `tests/every_route_answers.rs`, which lists every route that still answers
//! through it.

use axum::extract::Request;
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

/// The flat token of the backstop's refusal.
pub const NOT_IN_0_6: &str = "server.not_in_0_6";

/// The middleware: run the handler; a panic becomes the flat refusal.
pub async fn layer(req: Request, next: Next) -> Response {
    use futures_util::FutureExt as _;
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    match std::panic::AssertUnwindSafe(next.run(req)).catch_unwind().await {
        Ok(r) => r,
        Err(p) => {
            let what = p
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| p.downcast_ref::<&str>().map(|s| (*s).to_owned()))
                .unwrap_or_else(|| "a panic with no message".to_owned());
            tracing::error!(%method, %path, panic = %what, "route panicked; answered {NOT_IN_0_6}");
            // 0.6 rev 18: the fixed English beside the id (the localization
            // guard reads the pair); what panicked goes in `detail`.
            crate::auth::refusal::refuse_detail(
                StatusCode::NOT_IMPLEMENTED,
                "server.not_in_0_6",
                "This isn't available in this version yet.",
                format!("{method} {path}: {what}"),
            )
        }
    }
}
