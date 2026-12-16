//! `POST /v1/auth/attestation` (CIRISServer#9): a person's client asks this
//! node to record a claim the client signed.
//!
//! It answers a named 501. The request arrived as a 0.5 signed request and was
//! stored as a 0.5 local-tier attestation; persist 63 has neither, and the
//! edition-2 claim a client signs for itself goes to the statement door.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use crate::gone::persist::prelude::{Engine, HybridPolicy};

use super::verify::{self, VerifyError};

#[derive(Clone)]
struct AttestState {
    engine: Arc<Engine>,
    policy: HybridPolicy,
}

fn err(code: StatusCode, msg: impl Into<String>) -> Response {
    (code, Json(serde_json::json!({ "error": msg.into() }))).into_response()
}

async fn attestation(State(st): State<AttestState>, headers: HeaderMap, body: Bytes) -> Response {
    match verify::verify_request(&st.engine, &headers, &body, st.policy).await {
        Err(VerifyError::MissingHeader(h)) => err(StatusCode::UNAUTHORIZED, format!("missing {h}")),
        _ => crate::auth::verify::awaits_persist(),
    }
}

/// The attestation router. Default [`HybridPolicy::Strict`].
pub fn router(engine: Arc<Engine>, policy: HybridPolicy) -> Router {
    Router::new()
        .route("/v1/auth/attestation", axum::routing::post(attestation))
        .with_state(AttestState { engine, policy })
}
