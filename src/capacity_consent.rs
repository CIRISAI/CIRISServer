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
//! A node that cannot open its owner's key (claimed from another device)
//! answers `community.author_signer_unavailable` and authors nothing.

use axum::extract::State;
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

async fn parties(st: &ChatState) -> Result<(String, String), Response> {
    let agent = share::trace_signer(&st.engine).await.map_err(|e| refusal(&e))?;
    let scorer = crate::node_key::this_node_id(&st.engine)
        .await
        .map_err(|e| refusal(&SealError { kind: "node_unreadable".into(), detail: e.to_string() }))?;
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
    Ok((agent, scorer))
}

async fn answer(st: &ChatState, agent: &str, scorer: &str, row: Option<String>, code: StatusCode) -> Response {
    match share::consent_to_analysis_of(&st.engine, scorer, agent).await {
        Ok(s) => (code, Json(json!({ "scope": share::ANALYZE_SCOPE, "for_key": agent, "stance": word(s), "row": row }))).into_response(),
        Err(e) => refusal(&e),
    }
}

async fn read(State(st): State<ChatState>, headers: HeaderMap) -> Response {
    if let Err(r) = crate::contacts_chat::require_owner(&st, &headers).await {
        return r;
    }
    match parties(&st).await {
        Ok((agent, scorer)) => answer(&st, &agent, &scorer, None, StatusCode::OK).await,
        Err(r) => r,
    }
}

async fn write(st: &ChatState, headers: &HeaderMap, grant: bool) -> Response {
    let owner = match crate::contacts_chat::require_owner(st, headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let pen = match crate::communities::pen_of(st, headers, &owner).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let (agent, scorer) = match parties(st).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    // Split home: the owner of this node states their ownership of its agent
    // first (persist reads an agent's owner from rows about the agent key).
    if let Err(e) = crate::auth::ownership::ensure_agent_owned(&st.engine, pen.signer()).await {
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

async fn grant(State(st): State<ChatState>, headers: HeaderMap) -> Response {
    write(&st, &headers, true).await
}

async fn revoke(State(st): State<ChatState>, headers: HeaderMap) -> Response {
    write(&st, &headers, false).await
}

pub(crate) fn routes() -> Router<ChatState> {
    Router::new().route(
        "/v1/self/consent/capacity-analysis",
        axum::routing::get(read).post(grant).delete(revoke),
    )
}
