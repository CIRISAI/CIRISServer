//! `/v1/self/age` — **the person states their own age band, and reads it
//! back** (CIRISPersist#1307; CC ruling 2026-12-04, agreed by Eric).
//!
//! - `POST {band}`: the owner's own `age_self_declared:band:{band}:v1` row,
//!   drafted by persist's producer, signed by the owner's own key behind the
//!   owner's session, placed at `self` (it stays on the person's own nodes).
//!   A later statement replaces an earlier one.
//! - `GET`: the band as this node reads it for the session's own person
//!   (`Engine::age_band_fine(caller, caller)`), and only on a node that
//!   person owns. There is no read by another person's key id, here or on
//!   any other route: a gate that needs to know gets yes or no.
//!
//! What the read answers is persist's: a self-declared `adult` raises
//! nothing and reads `unknown`; the coarse `minor` reads `under_13`; an
//! expired statement reads `unknown`.

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use serde_json::json;

use crate::contacts_chat::ChatState;

/// The bands a person may state (persist's `age_self_declared`).
pub const BANDS: [&str; 5] = ["minor", "under_13", "13_15", "16_17", "adult"];

fn refuse(code: StatusCode, reason_id: &'static str, text: &'static str, detail: impl std::fmt::Display) -> Response {
    crate::auth::refusal::refuse_detail(code, reason_id, text, detail)
}

#[derive(serde::Deserialize)]
struct StateBody {
    band: String,
}

async fn state_band(State(st): State<ChatState>, headers: HeaderMap, body: axum::body::Bytes) -> Response {
    let owner = match crate::contacts_chat::require_owner(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let band = match serde_json::from_slice::<StateBody>(&body) {
        Ok(b) => b.band.trim().to_owned(),
        Err(e) => return refuse(StatusCode::BAD_REQUEST, "self.age_malformed_body", "That request didn't come through whole.", format!("expected {{\"band\": …}}: {e}")),
    };
    if !BANDS.contains(&band.as_str()) {
        return refuse(
            StatusCode::BAD_REQUEST,
            "self.age_band_unknown",
            "That isn't one of the age choices.",
            format!("band {band:?}; one of {BANDS:?}"),
        );
    }
    let pen = match crate::communities::pen_of(&st, &headers, &owner).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let now = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0);
    let draft = match ciris_persist::ask::produce::age_self_declared(&pen.pen, &band, now, None) {
        Ok(d) => d,
        Err(e) => return refuse(StatusCode::BAD_REQUEST, "self.age_band_unknown", "That isn't one of the age choices.", e),
    };
    let statement = match pen.sign(&draft).await {
        Ok(s) => s,
        Err(e) => return refuse(StatusCode::SERVICE_UNAVAILABLE, "self.age_sign_failed", "Your age couldn't be recorded. Try again.", e),
    };
    if let Err(e) = st.engine.put_edition2_statement(&statement, None).await {
        return refuse(StatusCode::CONFLICT, "self.age_put_refused", "Your age couldn't be recorded on this node.", format!("{e:?}"));
    }
    crate::mesh_runtime::wake_store().await;
    let row = ciris_persist::federation::edition2::names::RowId::of_statement(&statement).map(|r| r.hex());
    tracing::info!(owner = %pen.iss(), "self age: the owner stated their own band (kept at self)");
    (StatusCode::OK, Json(json!({ "stated": band, "row": row, "scope": "self" }))).into_response()
}

async fn read_band(State(st): State<ChatState>, headers: HeaderMap) -> Response {
    let owner = match crate::contacts_chat::require_owner(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    // The read asks whether the caller owns THIS NODE: on an agent install
    // that is the node key's engine, not the agent's.
    let engine = match crate::node_key::node_engine(&st.engine) {
        Ok(e) => e,
        Err(e) => return refuse(StatusCode::SERVICE_UNAVAILABLE, "self.age_unreadable", "Your age couldn't be read on this node right now.", e),
    };
    match engine.age_band_fine(&owner.key_id, &owner.key_id).await {
        Ok(b) => (StatusCode::OK, Json(json!({ "band": b.as_str(), "of": owner.key_id, "source": "self_declared" }))).into_response(),
        Err(e) => {
            let text = e.to_string();
            if text.contains("age_band_read_not_owner") || text.contains("age_band_read_not_subject") {
                refuse(StatusCode::FORBIDDEN, "self.age_read_not_owner", "Only you can read your age, on a device you own.", text)
            } else {
                // The owner reading has not concluded yet (the owner binding's
                // rows are not all held), or the store did not answer.
                refuse(StatusCode::SERVICE_UNAVAILABLE, "self.age_unreadable", "Your age couldn't be read on this node right now.", text)
            }
        }
    }
}

pub(crate) fn routes() -> Router<ChatState> {
    Router::new().route("/v1/self/age", axum::routing::get(read_band).post(state_band))
}
