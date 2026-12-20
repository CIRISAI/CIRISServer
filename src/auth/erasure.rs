//! `POST /v1/auth/erasure` (GDPR Art. 17, CIRISServer#9): a data subject asks
//! this node to erase what it holds of theirs.
//!
//! It answers a named 501: the request arrived as a 0.5 signed request, which
//! no 0.6 node checks, and persist 63 deleted the 0.5 actor eviction behind it
//! (`Engine::evict_actor`).

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use crate::gone::persist::prelude::{Engine, HybridPolicy};

use super::verify::{self, VerifyError};

#[derive(Clone)]
struct ErasureState {
    engine: Arc<Engine>,
    policy: HybridPolicy,
}

/// The flat refusal token of an erasure persist 62.0 does not perform.
pub const ERASURE_NOT_IN_62: &str = "erasure_not_in_62";

/// Whether a persist error is its `Error::Unsupported` answer (a retired or not
/// yet built call). By the error's own words, for the callers that hold it
/// already wrapped in another error; `unsupported_is_read_from_persists_own_error`
/// holds the words to persist's.
pub(crate) fn is_unsupported(e: &impl std::fmt::Display) -> bool {
    e.to_string().contains("is not carried by this directory")
}

/// `501 {reason_id: "erasure_not_in_62"}`: persist 62.0.0 answers
/// `Unsupported` for `method`; no workaround is attempted.
pub(crate) fn erasure_not_in_62(method: &str, e: &impl std::fmt::Display) -> Response {
    (
        StatusCode::NOT_IMPLEMENTED,
        Json(serde_json::json!({
            "error": format!("erasure is not performed by persist 62.0 ({method}: {e})"),
            "reason_id": ERASURE_NOT_IN_62,
        })),
    )
        .into_response()
}

fn err(code: StatusCode, msg: impl Into<String>) -> Response {
    (code, Json(serde_json::json!({ "error": msg.into() }))).into_response()
}

async fn erasure(State(st): State<ErasureState>, headers: HeaderMap, body: Bytes) -> Response {
    match verify::verify_request(&st.engine, &headers, &body, st.policy).await {
        Err(VerifyError::MissingHeader(h)) => err(StatusCode::UNAUTHORIZED, format!("missing {h}")),
        _ => crate::auth::verify::awaits_persist(),
    }
}

/// The erasure router. Default [`HybridPolicy::Strict`].
pub fn router(engine: Arc<Engine>, policy: HybridPolicy) -> Router {
    Router::new()
        .route("/v1/auth/erasure", axum::routing::post(erasure))
        .with_state(ErasureState { engine, policy })
}

#[cfg(test)]
mod tests {
    use super::is_unsupported;
    use crate::gone::persist::federation::Error;

    #[test]
    fn unsupported_is_read_from_persists_own_error() {
        assert!(is_unsupported(&Error::Unsupported { method: "any_method" }));
        assert!(is_unsupported(&format!("read: {}", Error::Unsupported { method: "any_method" })));
        assert!(!is_unsupported(&Error::Backend("disk".to_owned())));
    }
}
