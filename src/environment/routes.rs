//! The routes (see the module's own words).

use std::sync::Arc;

use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};

use super::service::{Params, Refusal};
use super::Environment;
use crate::gone::persist::prelude::Engine;

fn answer(r: Result<Value, Refusal>) -> Response {
    match r {
        Ok(data) => Json(json!({ "data": data })).into_response(),
        Err(refusal) => {
            tracing::info!(reason_id = refusal.reason_id(), "environment: refused");
            let status = StatusCode::from_u16(refusal.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            (status, Json(refusal.body())).into_response()
        }
    }
}

async fn free_tools(State(env): State<Environment>) -> Response {
    answer(Ok(env.free_tools().await))
}

async fn sources(State(env): State<Environment>) -> Response {
    answer(Ok(env.sources().await))
}

async fn read(
    State(env): State<Environment>,
    Path(tool): Path<String>,
    p: Result<Query<Params>, QueryRejection>,
) -> Response {
    match p {
        Ok(Query(p)) => answer(env.read(&tool, &p).await),
        Err(_) => answer(Err(Refusal::BadRequest)),
    }
}

/// JSON only: a page of another site cannot send that without asking first.
async fn refresh(
    State(env): State<Environment>,
    Path(tool): Path<String>,
    p: Result<Json<Params>, JsonRejection>,
) -> Response {
    match p {
        Ok(Json(p)) => answer(env.refresh(&tool, &p).await),
        Err(_) => answer(Err(Refusal::BadRequest)),
    }
}

/// The routes without their gate.
pub(super) fn ungated(env: Environment) -> Router {
    Router::new()
        .route("/v1/environment/free-tools", get(free_tools))
        .route("/v1/environment/sources", get(sources))
        .route("/v1/environment/{tool}", get(read))
        .route("/v1/environment/{tool}/refresh", post(refresh))
        .with_state(env)
}

/// The router, for the node's operator.
pub fn router(engine: Arc<Engine>, data_dir: &std::path::Path) -> Router {
    let gate = axum::middleware::from_fn_with_state(Arc::clone(&engine), crate::auth::operator_gate::require_operator);
    ungated(super::node::open(engine, data_dir)).route_layer(gate)
}
