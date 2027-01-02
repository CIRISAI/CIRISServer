//! `/v1/units`: the owner sees the adapters this node runs, sets them up and
//! asks them.
//!
//! Every route wants the OWNER'S session. To be a program on this computer is
//! not enough: a key is kept here, money is spent and questions leave the device.

use std::sync::Arc;

use axum::extract::rejection::JsonRejection;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use ciris_persist::prelude::Engine;
use ciris_units::{Ask, Asker, Call, Door, Refusal, Whose, Zeroizing, CALL_ARGUMENT_UNREPRESENTABLE};
use serde::Deserialize;
use serde_json::{json, Map, Value};

use super::door::NodeDoor;
use crate::auth::refusal::owner_gate::{invalid_session, missing_bearer, not_owner, store_unavailable};
use crate::owner_gate::{owner_caller, GateRefusal, OwnerCaller};

/// The longest request: a question to a model may hold pictures.
const LONGEST: usize = 24 << 20;

/// The routes.
pub fn router(door: Arc<NodeDoor>) -> Router {
    Router::new()
        .route("/v1/units", get(list))
        .route("/v1/units/ask", post(ask))
        .route("/v1/units/{unit}/settings/{name}", put(keep).delete(forget))
        .layer(DefaultBodyLimit::max(LONGEST))
        .with_state(door)
}

/// A call a person makes: no agent is in the loop, so nothing was reviewed.
#[derive(Deserialize)]
struct Asked {
    tool: String,
    #[serde(default)]
    arguments: Map<String, Value>,
    #[serde(default)]
    patience_ms: Option<u64>,
}

/// What is set.
#[derive(Deserialize)]
struct Kept {
    setting: Value,
    /// The key for the service it names. Left out, the one that is kept stays.
    #[serde(default)]
    secret: Option<String>,
}

async fn list(State(door): State<Arc<NodeDoor>>, headers: HeaderMap) -> Response {
    if let Err(r) = owner(door.engine(), &headers, true).await {
        return r;
    }
    answer(door.units().await.map(|units| json!({ "units": units })))
}

async fn ask(State(door): State<Arc<NodeDoor>>, headers: HeaderMap, body: Result<Json<Asked>, JsonRejection>) -> Response {
    if let Err(r) = owner(door.engine(), &headers, false).await {
        return r;
    }
    let Ok(Json(a)) = body else { return refused(unread()) };
    let call = Call::tool(a.tool, a.arguments, "");
    answer(door.ask(Ask { call, asker: Asker::Person, patience_ms: a.patience_ms }).await.map(|a| json!(a)))
}

async fn keep(
    State(door): State<Arc<NodeDoor>>,
    Path((unit, name)): Path<(String, String)>,
    headers: HeaderMap,
    body: Result<Json<Kept>, JsonRejection>,
) -> Response {
    let owner = match owner(door.engine(), &headers, false).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let Ok(Json(k)) = body else { return refused(unread()) };
    let secret = k.secret.map(Zeroizing::new);
    answer(door.keep_for(&owner.owner_key_id, &unit, &name, k.setting, secret).await.map(|()| json!({ "kept": true })))
}

async fn forget(State(door): State<Arc<NodeDoor>>, Path((unit, name)): Path<(String, String)>, headers: HeaderMap) -> Response {
    match owner(door.engine(), &headers, false).await {
        Ok(owner) => answer(door.forget_for(&owner.owner_key_id, &unit, &name).await.map(|()| json!({ "forgotten": true }))),
        Err(r) => r,
    }
}

/// The owner, by their session; where it only reads, somebody they let act for
/// them too.
#[allow(clippy::result_large_err)]
pub(super) async fn owner(engine: &Engine, headers: &HeaderMap, a_delegate_too: bool) -> Result<OwnerCaller, Response> {
    owner_caller(engine, headers, a_delegate_too).await.map_err(|e| match e {
        GateRefusal::NoSession if headers.contains_key(header::AUTHORIZATION) => invalid_session(),
        GateRefusal::NoSession => missing_bearer(),
        GateRefusal::NotOwner | GateRefusal::Delegated | GateRefusal::Unowned => not_owner("Only this device's owner can do this."),
        GateRefusal::Store(e) => store_unavailable(e),
    })
}

/// A body that is none. What was wrong with it is not told: the words for that
/// can hold what was in it, a key among them, and a refusal goes to the log.
pub(super) fn unread() -> Refusal {
    Refusal::new(Whose::Node, super::ARGUMENTS_UNREADABLE, "The request does not read.")
}

pub(super) fn answer(said: Result<Value, Refusal>) -> Response {
    match said {
        Ok(v) => Json(v).into_response(),
        Err(r) => refused(r),
    }
}

pub(super) fn refused(r: Refusal) -> Response {
    let code = match (r.whose, r.reason.as_str()) {
        (Whose::Service | Whose::Unreachable, _) => StatusCode::BAD_GATEWAY,
        (_, super::ARGUMENTS_UNREADABLE | super::SETTING_REFUSED | CALL_ARGUMENT_UNREPRESENTABLE) => StatusCode::BAD_REQUEST,
        (_, super::NO_SUCH_UNIT | super::NO_SUCH_TOOL | super::admission::NO_SUCH_ROW) => StatusCode::NOT_FOUND,
        (Whose::Node, _) => StatusCode::CONFLICT,
    };
    let wait = r.retry_after_ms.map(|ms| HeaderValue::from(ms.div_ceil(1000)));
    let mut body = json!({ "error": r.text, "reason_id": r.reason, "whose": r.whose, "captures": r.captures });
    // A member without a value is left out.
    if let Some(detail) = r.detail {
        body["detail"] = detail.into();
    }
    let mut response = (code, Json(body)).into_response();
    if let Some(wait) = wait {
        response.headers_mut().insert(header::RETRY_AFTER, wait);
    }
    response
}
