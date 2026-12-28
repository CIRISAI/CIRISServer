//! `POST /v1/auth/consent` (CIRISServer#9): a person's client records a consent
//! the client signed.
//!
//! It answers a named 501, as [`super::attestation`] does and for the same
//! reason. The owner's own consents are edition-2 rows written with the owner's
//! pen on this node.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use crate::gone::persist::prelude::{Engine, HybridPolicy};

use super::verify::{self, VerifyError};

#[derive(Clone)]
struct ConsentState {
    engine: Arc<Engine>,
    policy: HybridPolicy,
}

fn err(code: StatusCode, msg: impl Into<String>) -> Response {
    (code, Json(serde_json::json!({ "error": msg.into() }))).into_response()
}

async fn consent(State(st): State<ConsentState>, headers: HeaderMap, body: Bytes) -> Response {
    match verify::verify_request(&st.engine, &headers, &body, st.policy).await {
        Err(VerifyError::MissingHeader(h)) => err(StatusCode::UNAUTHORIZED, format!("missing {h}")),
        _ => crate::auth::verify::awaits_persist(),
    }
}

/// The consent router. Default [`HybridPolicy::Strict`].
pub fn router(engine: Arc<Engine>, policy: HybridPolicy) -> Router {
    Router::new()
        .route("/v1/auth/consent", axum::routing::post(consent))
        .with_state(ConsentState { engine, policy })
}
