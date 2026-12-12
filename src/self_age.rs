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
//! What the read answers is persist's, with one addition: persist reads a
//! self-declared `adult` as `unknown` (it raises nothing for a gate), and the
//! person's own read here answers `adult` for it (0.6.10; Eric 12-11). The
//! coarse `minor` reads `under_13`; an expired statement reads `unknown`.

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
        Ok(b) => {
            // Persist reads a self-declared adult as `unknown` (it raises
            // nothing for a gate). The person's own read says what they
            // stated: `adult` when their newest live statement is one
            // (Eric 12-11: "self declared adult needs to work"). Reached
            // only after persist's owner check passed.
            let band = if b.as_str() == "unknown" && stated_adult(&engine, &owner.key_id).await {
                "adult"
            } else {
                b.as_str()
            };
            (StatusCode::OK, Json(json!({ "band": band, "of": owner.key_id, "source": "self_declared" }))).into_response()
        }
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

/// Whether `subject`'s newest self-declared band, asserted by now, not
/// withdrawn and not expired, is `adult`. The same selection persist's
/// `self_declared_band_fine` makes (newest by `asserted_at`, a tie to the
/// lowest row id), read for the one band persist does not answer. A read
/// that cannot conclude says no.
async fn stated_adult(engine: &ciris_persist::Engine, subject: &str) -> bool {
    use ciris_persist::ask::rows::{self, Loaded};
    let dir = engine.federation_directory();
    let now = chrono::Utc::now().timestamp_millis();
    let Ok(ids) = rows::rows_about(dir.as_ref(), subject).await else { return false };
    let mut newest: Option<(i64, ciris_persist::federation::edition2::names::RowId, bool, Option<u64>)> = None;
    for id in ids {
        let Ok(Loaded::Row(r)) = rows::load_row(dir.as_ref(), &id).await else { continue };
        if r.sub != subject || r.signer != subject || r.row_type != "scores" {
            continue;
        }
        let Some(payload) = r.payload.as_ref() else { continue };
        let Some(dim) = payload.get_text("dimension").and_then(|v| v.as_text()) else { continue };
        let Some(band) = dim.strip_prefix("age_self_declared:band:").and_then(|b| b.strip_suffix(":v1")) else { continue };
        if r.asserted_at_ms > now {
            continue;
        }
        match ciris_persist::ask::withdrawals::withdrawn_held(dir.as_ref(), &r).await {
            Ok(Ok(None)) => {}
            Ok(Ok(Some(_))) => continue,
            _ => return false,
        }
        let expires = match payload.get_text("expires_at") {
            Some(ciris_verify_core::cde::Value::Uint(u)) => Some(*u),
            _ => None,
        };
        let newer = newest.as_ref().is_none_or(|(at, cur, _, _)| r.asserted_at_ms > *at || (r.asserted_at_ms == *at && r.id < *cur));
        if newer {
            newest = Some((r.asserted_at_ms, r.id, band == "adult", expires));
        }
    }
    matches!(newest, Some((_, _, true, expires)) if expires.is_none_or(|e| i64::try_from(e).is_ok_and(|e| e > now)))
}

pub(crate) fn routes() -> Router<ChatState> {
    Router::new().route("/v1/self/age", axum::routing::get(read_band).post(state_band))
}
