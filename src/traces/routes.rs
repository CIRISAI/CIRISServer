//! The owner's read of their agent's traces on this node (owner session only;
//! the same gate as the drive: a bearer that resolves, not delegated, the
//! owner's role, on a node with an owner binding).
//!
//! 0.6 rev 15: the traces read are the ones KEPT LOCALLY (persist 62.0.2
//! `keep_trace_local`, unscrubbed, no signed row).
//!
//! - `GET /v1/traces[?agent_id_hash=<hash>]` — every trace kept here (of one
//!   agent, when given), newest first: `trace_id`, `thought_id`, `task_id`,
//!   `agent_id_hash`, `trace_level`, `trace_schema_version`,
//!   `component_count`, `completed_at`.
//! - `GET /v1/traces/{trace_id}` — one trace with its `components`
//!   (`event_type`, `attempt_index`, `timestamp`, `data` as kept).

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use ciris_persist::Engine;
use serde::Deserialize;
use serde_json::json;

#[derive(Debug, Deserialize)]
pub struct AgentQuery {
    pub agent_id_hash: Option<String>,
}

fn refuse(status: StatusCode, error: &str, detail: impl Into<String>) -> Response {
    (status, Json(json!({"error": error, "reason_id": error, "detail": detail.into()}))).into_response()
}

async fn gate(engine: &Engine, headers: &HeaderMap) -> Result<(), Response> {
    use crate::drive_auth::OwnerRefusal;
    match crate::drive_auth::owner_session(engine, headers).await {
        Ok(_) => Ok(()),
        Err(OwnerRefusal::Delegated) => Err(refuse(
            StatusCode::FORBIDDEN,
            "traces.delegated_session",
            "A delegated sign-in can't read the traces of the owner's AI assistant.",
        )),
        Err(OwnerRefusal::NoOwnerSession) => Err(refuse(
            StatusCode::FORBIDDEN,
            "traces.owner_session_required",
            "Only this device's owner, signed in, can read its AI assistant's traces.",
        )),
    }
}

async fn list(
    State(engine): State<Arc<Engine>>,
    headers: HeaderMap,
    Query(q): Query<AgentQuery>,
) -> Response {
    if let Err(r) = gate(&engine, &headers).await {
        return r;
    }
    let agent = q.agent_id_hash.filter(|a| !a.trim().is_empty());
    match super::store::list_local(&engine, agent.as_deref()).await {
        Ok(traces) => Json(json!({
            "agent_id_hash": agent,
            "traces": traces.iter().map(super::store::LocalTrace::summary_json).collect::<Vec<_>>(),
        }))
        .into_response(),
        Err(e) => refuse(StatusCode::INTERNAL_SERVER_ERROR, "traces.read_failed", e.0),
    }
}

async fn one(
    State(engine): State<Arc<Engine>>,
    headers: HeaderMap,
    Path(trace_id): Path<String>,
) -> Response {
    if let Err(r) = gate(&engine, &headers).await {
        return r;
    }
    match super::store::read_local(&engine, &trace_id).await {
        Ok(None) => refuse(StatusCode::NOT_FOUND, "traces.not_held", trace_id),
        Ok(Some(t)) => Json(json!({"trace": t.to_json()})).into_response(),
        Err(e) => refuse(StatusCode::INTERNAL_SERVER_ERROR, "traces.read_failed", e.0),
    }
}

/// The two owner-gated read routes.
pub fn router(engine: Arc<Engine>) -> Router {
    Router::new()
        .route("/v1/traces", get(list))
        .route("/v1/traces/{trace_id}", get(one))
        .with_state(engine)
}
