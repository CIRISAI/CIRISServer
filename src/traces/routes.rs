//! The owner's read of their agent's traces on this node (owner session only;
//! the same gate as the drive: a bearer that resolves, not delegated, the
//! owner's role, on a node with an owner binding).
//!
//! - `GET /v1/traces[?agent=<identity-ref>]` — the trace rows that agent
//!   signed, newest first. With no `agent`, this engine's own identity (on an
//!   agent install, the agent).
//! - `GET /v1/traces/{trace_id}[?agent=...]` — one row, its blob's bytes as
//!   stored (`trace_blob_base64`) and their parse (`trace`).

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use base64::Engine as _;
use ciris_persist::Engine;
use serde::Deserialize;
use serde_json::json;

#[derive(Debug, Deserialize)]
pub struct AgentQuery {
    pub agent: Option<String>,
}

fn refuse(status: StatusCode, error: &str, detail: impl Into<String>) -> Response {
    (status, Json(json!({"error": error, "detail": detail.into()}))).into_response()
}

async fn gate(engine: &Engine, headers: &HeaderMap) -> Result<(), Response> {
    use crate::drive_auth::OwnerRefusal;
    match crate::drive_auth::owner_session(engine, headers).await {
        Ok(_) => Ok(()),
        Err(OwnerRefusal::Delegated) => Err(refuse(
            StatusCode::FORBIDDEN,
            "traces.delegated_session",
            "a delegated session does not read the owner's agent traces",
        )),
        Err(OwnerRefusal::NoOwnerSession) => Err(refuse(
            StatusCode::FORBIDDEN,
            "traces.owner_session_required",
            "the node's owner, signed in, reads its agent's traces",
        )),
    }
}

async fn agent_of(engine: &Engine, q: AgentQuery) -> Result<String, Response> {
    match q.agent.filter(|a| !a.trim().is_empty()) {
        Some(a) => Ok(a),
        None => engine.local_derived_key_id().await.map_err(|e| {
            refuse(StatusCode::INTERNAL_SERVER_ERROR, "traces.no_identity", e.to_string())
        }),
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
    let agent = match agent_of(&engine, q).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    match super::store::list_traces(&engine, &agent).await {
        Ok(rows) => Json(json!({
            "agent": agent,
            "traces": rows.iter().map(super::store::TraceRow::to_json).collect::<Vec<_>>(),
        }))
        .into_response(),
        Err(e) => refuse(StatusCode::INTERNAL_SERVER_ERROR, "traces.read_failed", e.0),
    }
}

async fn one(
    State(engine): State<Arc<Engine>>,
    headers: HeaderMap,
    Path(trace_id): Path<String>,
    Query(q): Query<AgentQuery>,
) -> Response {
    if let Err(r) = gate(&engine, &headers).await {
        return r;
    }
    let agent = match agent_of(&engine, q).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    match super::store::read_trace(&engine, &agent, &trace_id).await {
        Ok(None) => refuse(StatusCode::NOT_FOUND, "traces.not_held", trace_id),
        Ok(Some((row, bytes))) => {
            let trace = bytes
                .as_deref()
                .and_then(|b| serde_json::from_slice::<serde_json::Value>(b).ok());
            Json(json!({
                "row": row.to_json(),
                "blob_held": bytes.is_some(),
                "trace_blob_base64": bytes.as_deref().map(|b| base64::engine::general_purpose::STANDARD.encode(b)),
                "trace": trace,
            }))
            .into_response()
        }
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
