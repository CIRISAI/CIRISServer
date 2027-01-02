//! `/v1/self/age` — **the person states their own age band, and reads it
//! back** (CIRISPersist#1307; CC ruling 2026-12-04, agreed by Eric).
//!
//! - `POST {band}`: the owner's own `age_self_declared:band:{band}:v1` row,
//!   drafted by persist's producer, signed by the owner's own key behind the
//!   owner's session, placed at `self` (it stays on the person's own nodes).
//!   A later statement never raises an earlier one: the lowest stands.
//! - `GET`: the band as this node reads it for the session's own person
//!   (`Engine::age_band_fine(caller, caller)`), and only on a node that
//!   person owns. There is no read by another person's key id, here or on
//!   any other route: a gate that needs to know gets yes or no.
//!
//! What the read answers (0.6.10, Constitution rc24): the LOWEST band among
//! the person's own statements, so `adult` for a person who only ever
//! stated adult, and a minor band stays once stated, whatever is stated or
//! withdrawn later. The coarse `minor` reads `under_13`; with no live statement the
//! read is `unknown`. (Persist 62.7 reads the newest and an adult as
//! `unknown`; its answer stands when the person has no own row.)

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
        return refuse(StatusCode::CONFLICT, "self.age_put_refused", "Your age couldn't be recorded on this device.", format!("{e:?}"));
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
        Err(e) => return refuse(StatusCode::SERVICE_UNAVAILABLE, "self.age_unreadable", "Your age couldn't be read on this device right now.", e),
    };
    match engine.age_band_fine(&owner.key_id, &owner.key_id).await {
        Ok(b) => {
            // The person's own read answers the LOWEST band among their own
            // live statements (Constitution rc24: a self-declared adult is
            // enough for community scope, and a minor band is never undone
            // by a later own adult statement). Persist 62.7 reads the newest
            // and reads an adult as `unknown`; with no own row its answer
            // stands. Reached only after persist's owner check passed.
            let band = lowest_own_band(&engine, &owner.key_id).await.ok().flatten().unwrap_or(b.as_str());
            (StatusCode::OK, Json(json!({ "band": band, "of": owner.key_id, "source": "self_declared" }))).into_response()
        }
        Err(e) => {
            let text = e.to_string();
            if text.contains("age_band_read_not_owner") || text.contains("age_band_read_not_subject") {
                refuse(StatusCode::FORBIDDEN, "self.age_read_not_owner", "Only you can read your age, on a device you own.", text)
            } else {
                // The owner reading has not concluded yet (the owner binding's
                // rows are not all held), or the store did not answer.
                refuse(StatusCode::SERVICE_UNAVAILABLE, "self.age_unreadable", "Your age couldn't be read on this device right now.", text)
            }
        }
    }
}

/// The order of the bands, most protective first. The coarse `minor` reads
/// as `under_13`, as persist reads it.
fn band_rank(band: &str) -> Option<(u8, &'static str)> {
    match band {
        "minor" | "under_13" => Some((0, "under_13")),
        "13_15" => Some((1, "13_15")),
        "16_17" => Some((2, "16_17")),
        "adult" => Some((3, "adult")),
        _ => None,
    }
}

/// **The lowest band among `subject`'s own self-declared rows** (Constitution
/// rc24, provisional until its sentences land): the lowest of the person's
/// own MINOR statements, live, withdrawn or expired; with none, their own
/// live adult statement. A minor band is never undone by the person's own
/// word (a later adult statement, a withdrawal); only a witness's adult row
/// lifts it, which is persist's reading and not this one. `None` with no
/// such row.
///
/// # Errors
/// A read does not conclude (the person's own read then keeps persist's answer).
async fn lowest_own_band(engine: &ciris_persist::Engine, subject: &str) -> Result<Option<&'static str>, String> {
    use ciris_persist::ask::rows::{self, Loaded};
    let dir = engine.federation_directory();
    let now = chrono::Utc::now().timestamp_millis();
    let ids = rows::rows_about(dir.as_ref(), subject).await.map_err(|e| format!("rows_about: {e:?}"))?;
    let mut lowest: Option<(u8, &'static str)> = None;
    for id in ids {
        let Ok(Loaded::Row(r)) = rows::load_row(dir.as_ref(), &id).await else { continue };
        if r.sub != subject || r.signer != subject || r.row_type != "scores" {
            continue;
        }
        let Some(payload) = r.payload.as_ref() else { continue };
        let Some(dim) = payload.get_text("dimension").and_then(|v| v.as_text()) else { continue };
        let Some(band) = dim.strip_prefix("age_self_declared:band:").and_then(|b| b.strip_suffix(":v1")).and_then(band_rank) else {
            continue;
        };
        if r.asserted_at_ms > now {
            continue;
        }
        // A MINOR statement counts whether or not it was withdrawn or has
        // expired (CC 3.2: "a retracted minor row still counts, and a
        // self-declared adult lifts nothing"; the text gives a minor
        // statement no age-out). An ADULT statement counts only while live.
        if band.0 == 3 {
            match ciris_persist::ask::withdrawals::withdrawn_held(dir.as_ref(), &r).await {
                Ok(Ok(None)) => {}
                Ok(Ok(Some(_))) => continue,
                other => return Err(format!("whether an age statement was withdrawn: {other:?}")),
            }
            if let Some(ciris_verify_core::cde::Value::Uint(e)) = payload.get_text("expires_at") {
                if !i64::try_from(*e).is_ok_and(|e| e > now) {
                    continue;
                }
            }
        }
        if lowest.is_none_or(|(rank, _)| band.0 < rank) {
            lowest = Some(band);
        }
    }
    Ok(lowest.map(|(_, name)| name))
}

/// Whether `person` stated here that they are under 18. Nothing is signed for them that
/// says they are an adult (CC 3.2; CIRISServer#1184).
///
/// # Errors
/// Their statements do not read now.
pub(crate) async fn holds_a_minors_band(engine: &ciris_persist::Engine, person: &str) -> Result<bool, String> {
    Ok(lowest_own_band(engine, person).await?.is_some_and(|b| b != "adult"))
}

pub(crate) fn routes() -> Router<ChatState> {
    Router::new().route("/v1/self/age", axum::routing::get(read_band).post(state_band))
}
