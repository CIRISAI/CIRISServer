//! `/v1/self/consent/capacity-analysis` — **the owner states, withdraws and
//! reads consent to analysis of the agent's traces** (CIRISServer#931, #900).
//!
//! The consent is the owner's (Eric, 2026-10-16: consent is authored by the
//! human, never by the agent's or the node's key): `POST` writes the owner's
//! `consent:state:granted:v1` row (scope `analyze:capacity`) for the key that
//! signs this node's traces, `DELETE` the `consent:state:revoked:v1` row,
//! both signed by the owner's own key behind the owner's session. `GET`
//! reads the stance for the owner. While the stance is `granted`, every
//! captured trace is also shared ([`crate::traces::share`]).
//!
//! A node whose agent and node are one key answers 409
//! `consent.single_key_node`: nothing is shared there.
//!
//! **From another device** (CIRISServer#1174). An agent may run where its owner's key
//! never comes to:
//! - on a device that has the key, `?agent=<key>` names any agent of the owner's
//!   (`GET /v1/self/agents`). The row is placed with the owner's own devices, so it
//!   reaches the agent's node by itself;
//! - on the agent's node, `POST` and `DELETE` answer 409 `consent.sign_elsewhere`
//!   with what to sign. It stays among `GET /v1/self/owner-requests` until it is
//!   signed, or the owner says otherwise there.

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use ciris_persist::federation::hard_case::ConsentState;
use serde_json::json;

use crate::contacts_chat::ChatState;
use crate::traces::seal::SealError;
use crate::traces::share;

fn word(s: ConsentState) -> &'static str {
    match s {
        ConsentState::Granted => "granted",
        ConsentState::Revoked => "revoked",
        ConsentState::Expired => "expired",
        _ => "unspecified",
    }
}

fn refusal(e: &SealError) -> Response {
    let code = match e.kind.as_str() {
        "consent_signer_not_owner" => StatusCode::FORBIDDEN,
        "consent_row_invalid" | "consent_put_refused" => StatusCode::CONFLICT,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    };
    (code, Json(json!({ "error": e.detail, "reason_id": format!("consent.{}", e.kind) }))).into_response()
}

#[derive(Default, serde::Deserialize)]
struct Of {
    /// Another agent of the owner's than the one that runs here.
    agent: Option<String>,
}

/// The agent, the node that scores, and whether the agent runs here.
async fn parties(st: &ChatState, of: &Of) -> Result<(String, String, bool), Response> {
    let own = share::trace_signer(&st.engine).await.map_err(|e| refusal(&e))?;
    let scorer = crate::node_key::this_node_id(&st.engine)
        .await
        .map_err(|e| refusal(&SealError { kind: "node_unreadable".into(), detail: e.to_string() }))?;
    let (agent, here) = match &of.agent {
        Some(a) if *a != own => (a.clone(), false),
        _ => (own, true),
    };
    if agent == scorer {
        return Err((
            StatusCode::CONFLICT,
            Json(json!({
                "error": "this node and its agent are one key: there is no separate agent whose traces could be analysed (a key never scores itself, CC 3.4.5)",
                "reason_id": "consent.single_key_node",
            })),
        )
            .into_response());
    }
    Ok((agent, scorer, here))
}

async fn answer(st: &ChatState, agent: &str, scorer: &str, row: Option<String>, code: StatusCode) -> Response {
    match share::consent_to_analysis_of(&st.engine, scorer, agent).await {
        Ok(s) => (code, Json(json!({ "scope": share::ANALYZE_SCOPE, "for_key": agent, "stance": word(s), "row": row }))).into_response(),
        Err(e) => refusal(&e),
    }
}

async fn read(State(st): State<ChatState>, headers: HeaderMap, Query(of): Query<Of>) -> Response {
    let owner = match crate::contacts_chat::require_owner(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    match parties(&st, &of).await {
        Ok((agent, _, false)) if crate::agent_places::owns(&st.engine, &owner.key_id, &agent).await.is_err() => not_theirs(&agent),
        Ok((agent, scorer, _)) => answer(&st, &agent, &scorer, None, StatusCode::OK).await,
        Err(r) => r,
    }
}

fn not_theirs(agent: &str) -> Response {
    refusal(&SealError {
        kind: "consent_signer_not_owner".into(),
        detail: format!("{agent} is no agent of the owner's that this node has heard of"),
    })
}

/// The owner said it on the node of an agent of theirs, where their key is not: what
/// to sign on a device that has it. `None` where nothing is to be signed.
async fn sign_elsewhere(st: &ChatState, owner: &str, agent: &str, scorer: &str, grant: bool) -> Option<Response> {
    share::ask_owner(agent, grant);
    let request = match crate::agent_requests::consent_asked(&st.engine, scorer, owner).await {
        Ok(Some(r)) => vec![r],
        Ok(None) => return None,
        // Whose the agent is has to be signed first; this is asked for after it.
        Err(e) => {
            tracing::info!(agent, why = %e, "consent to capacity analysis: asked of the owner later");
            Vec::new()
        }
    };
    Some(crate::auth::refusal::refuse_with(
        StatusCode::CONFLICT,
        "consent.sign_elsewhere",
        "Your key isn't on this device. Approve this on a device that has it.",
        json!({ "agent": agent, "requests": request }),
    ))
}

async fn write(st: &ChatState, headers: &HeaderMap, of: &Of, grant: bool) -> Response {
    let owner = match crate::contacts_chat::require_owner(st, headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let (agent, scorer, here) = match parties(st, of).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let pen = match crate::communities::pen_of(st, headers, &owner).await {
        Ok(p) => p,
        Err(r) if !here || owner.caller.actor.is_some() => return r,
        Err(_) => {
            return match sign_elsewhere(st, &owner.key_id, &agent, &scorer, grant).await {
                Some(r) => r,
                None => answer(st, &agent, &scorer, None, StatusCode::OK).await,
            }
        }
    };
    // Split home: the owner of this node states their ownership of its agent
    // first (persist reads an agent's owner from rows about the agent key).
    if !here {
        if crate::agent_places::owns(&st.engine, pen.iss(), &agent).await.is_err() {
            return not_theirs(&agent);
        }
    } else if let Err(e) = crate::auth::ownership::ensure_agent_owned(&st.engine, pen.signer()).await {
        let (code, kind) = match &e {
            crate::auth::ownership::OwnershipError::Validation(_) => (StatusCode::FORBIDDEN, "consent_signer_not_owner"),
            crate::auth::ownership::OwnershipError::Held { .. } => (StatusCode::CONFLICT, "agent_binding_held"),
            _ => (StatusCode::SERVICE_UNAVAILABLE, "agent_binding_failed"),
        };
        return (code, Json(json!({ "error": e.to_string(), "reason_id": format!("consent.{kind}") }))).into_response();
    }
    let done = if grant {
        share::grant_analysis(&st.engine, &pen, &agent, &scorer).await
    } else {
        share::revoke_analysis(&st.engine, &pen, &agent, &scorer).await
    };
    match done {
        Ok(row) => {
            tracing::info!(owner = %pen.iss(), agent = %agent, grant, written = row.is_some(), "consent to capacity analysis: the owner's act");
            answer(st, &agent, &scorer, row, StatusCode::OK).await
        }
        Err(e) => refusal(&e),
    }
}

async fn grant(State(st): State<ChatState>, headers: HeaderMap, Query(of): Query<Of>) -> Response {
    write(&st, &headers, &of, true).await
}

async fn revoke(State(st): State<ChatState>, headers: HeaderMap, Query(of): Query<Of>) -> Response {
    write(&st, &headers, &of, false).await
}

pub(crate) fn routes() -> Router<ChatState> {
    Router::new().route(
        "/v1/self/consent/capacity-analysis",
        axum::routing::get(read).post(grant).delete(revoke),
    )
}
