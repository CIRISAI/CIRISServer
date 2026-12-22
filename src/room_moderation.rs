//! 0.7.7: **room moderation over HTTP, step 2** (CIRISServer#911, tracker
//! CIRISServer#1035): a moderator's flag on a message or a room file, its
//! clear, and a member's own choice to see a flagged item. The rows are
//! persist's (`crate::rooms::RoomsHost::flag_item` and its neighbours); this
//! module is the person's door to them.
//!
//! The paths and the flag's body are the ones the app already sends
//! (CIRISClient `CIRISApiClient.kt`, `moderateRoomItem` and
//! `revealRoomItem`):
//!
//! | route | who | what |
//! |---|---|---|
//! | `POST /v1/chat/{id}/items/{item}/flag` `{"class"}` | a member, owner session | a `content_class:{class}` row; it holds only where its signer holds `moderate` at the head it names |
//! | `POST /v1/chat/{id}/items/{item}/clear` | the flag's signer | a withdrawal of each standing flag of theirs on the item |
//! | `POST /v1/chat/{id}/items/{item}/reveal` | a member | the member's own `view_consent:{class}` for each class flagged on the item |
//! | `GET /v1/chat/{id}/items/{item}/moderation` | a member, or a delegate with `chat_read` | the flags on the item as persist reads them |
//!
//! Every answer is the item's flags as persist reads them after the act
//! (`content_class_flags`: per flag, whether its signer held `moderate` over
//! the room at the head the flag names).
//!
//! NOT SERVED YET: the hold on the read path (a member's read answering a
//! flagged item as held until that member chooses to see it). Persist v63.3.0
//! has no reading of "is item I withheld for reader R" under a moderator's
//! flag: `ask::moderation::item_view` reads a flag only as a members' report
//! (it passes no withhold to the Kernel's `report_state`), and the reading of
//! the reader's own consent (`view_of`) is private. So the node does not name
//! [`FEATURE`] in `features` of `GET /v1/federation/conformance`, and the app
//! keeps the moderation ladder off (CIRISClient#512).
#![allow(clippy::result_large_err)]

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};

use crate::auth::gate::CapabilityVerb;
use crate::auth::refusal::refuse;
use crate::contacts_chat::{require_owner, require_verb, ChatState, Owner};
use ciris_persist::federation::edition2::names::RowId;

use crate::rooms::{self, ItemFlagsView, Refusal, RoomView, Writer};

/// The word a node names in `features` of `GET /v1/federation/conformance`
/// when flags HOLD items on its read path (CIRISServer#911, 2026-12-18). Not
/// named yet: see the module.
pub const FEATURE: &str = "room:moderation";

fn answer(r: Refusal) -> Response {
    let code = StatusCode::from_u16(r.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    refuse(code, r.reason, r.detail)
}

fn malformed(detail: impl Into<String>) -> Response {
    refuse(StatusCode::BAD_REQUEST, "moderation.malformed", detail)
}

/// The room, with the caller seated in it, and the item named by its hex id.
async fn room_and_item(st: &ChatState, owner: &Owner, id: &str, item: &str) -> Result<(RoomView, RowId), Response> {
    let Some(row) = rooms::row_of_hex(item) else {
        return Err(malformed(format!("{item:?} is not a row id (64 hex)")));
    };
    let room = crate::communities::room_as_member(st, owner, id).await?;
    Ok((room, row))
}

/// An act: an owner session (never a delegate) and the person's pen in the
/// room, as every other room write.
async fn actor(st: &ChatState, headers: &HeaderMap) -> Result<(Owner, Writer), Response> {
    let owner = require_owner(st, headers).await?;
    if let Some(r) = require_verb(&owner, CapabilityVerb::ChatAuthor, "moderation.delegate_may_not_act") {
        return Err(r);
    }
    let pen = crate::communities::chat_pen_of(st, headers, &owner).await?;
    Ok((owner, pen))
}

fn view_json(v: &ItemFlagsView, written: &[RowId]) -> serde_json::Value {
    serde_json::json!({
        "community_id": v.community_id,
        "item_attestation_id": v.item_attestation_id,
        "flags": v.flags,
        "waiting": v.waiting,
        "written": written.iter().map(rooms::hex_of).collect::<Vec<_>>(),
        // The read path does not hold flagged items on this node yet.
        "hold_served": false,
    })
}

/// After an act: the item's flags as persist reads them now, or, while the
/// room cannot be read, the rows written alone (the act stands either way).
async fn after(st: &ChatState, room: &RoomView, item: &RowId, written: &[RowId]) -> Response {
    match st.rooms.item_flags(room, item).await {
        Ok(v) => Json(view_json(&v, written)).into_response(),
        Err(r) => {
            tracing::info!(room = %room.group, reason = r.reason, detail = %r.detail, "moderation: the act is written; its reading waits");
            Json(serde_json::json!({
                "community_id": room.group,
                "item_attestation_id": rooms::hex_of(item),
                "written": written.iter().map(rooms::hex_of).collect::<Vec<_>>(),
                "reading": r.reason,
                "hold_served": false,
            }))
            .into_response()
        }
    }
}

#[derive(serde::Deserialize)]
struct FlagBody {
    class: String,
}

async fn flag(
    State(st): State<ChatState>,
    headers: HeaderMap,
    Path((id, item)): Path<(String, String)>,
    body: axum::body::Bytes,
) -> Response {
    let (owner, pen) = match actor(&st, &headers).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let Ok(b) = serde_json::from_slice::<FlagBody>(&body) else {
        return malformed("the body is {\"class\": \"reported\" | \"infohazard\"}");
    };
    let (room, row) = match room_and_item(&st, &owner, &id, &item).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    match st.rooms.flag_item(&room, &pen, &row, b.class.trim()).await {
        Ok(f) => after(&st, &room, &row, &[f]).await,
        Err(r) => answer(r),
    }
}

async fn clear(State(st): State<ChatState>, headers: HeaderMap, Path((id, item)): Path<(String, String)>) -> Response {
    let (owner, pen) = match actor(&st, &headers).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let (room, row) = match room_and_item(&st, &owner, &id, &item).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    match st.rooms.clear_item(&room, &pen, &row).await {
        Ok(ws) => after(&st, &room, &row, &ws).await,
        Err(r) => answer(r),
    }
}

async fn reveal(State(st): State<ChatState>, headers: HeaderMap, Path((id, item)): Path<(String, String)>) -> Response {
    let (owner, pen) = match actor(&st, &headers).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let (room, row) = match room_and_item(&st, &owner, &id, &item).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    match st.rooms.reveal_item(&room, &pen, &row).await {
        Ok(ws) => after(&st, &room, &row, &ws).await,
        Err(r) => answer(r),
    }
}

async fn read(State(st): State<ChatState>, headers: HeaderMap, Path((id, item)): Path<(String, String)>) -> Response {
    let owner = match require_owner(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    if let Some(r) = require_verb(&owner, CapabilityVerb::ChatRead, "moderation.delegation_denied") {
        return r;
    }
    let (room, row) = match room_and_item(&st, &owner, &id, &item).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    match st.rooms.item_flags(&room, &row).await {
        Ok(v) => Json(view_json(&v, &[])).into_response(),
        Err(r) => answer(r),
    }
}

/// The routes, merged into the chat router (they share its state).
pub(crate) fn routes() -> Router<ChatState> {
    use axum::routing::{get, post};
    Router::new()
        .route("/v1/chat/{community_id}/items/{item_id}/flag", post(flag))
        .route("/v1/chat/{community_id}/items/{item_id}/clear", post(clear))
        .route("/v1/chat/{community_id}/items/{item_id}/reveal", post(reveal))
        .route("/v1/chat/{community_id}/items/{item_id}/moderation", get(read))
}

#[cfg(test)]
mod tests {
    use super::FEATURE;

    /// The word the app turns moderation back on from (CIRISServer#911,
    /// 2026-12-18), spelled as the app reads it.
    #[test]
    fn the_feature_word_is_the_apps() {
        assert_eq!(FEATURE, "room:moderation");
    }

    /// Until flags hold items on the read path the node does not name the
    /// word (CIRISClient#512 turns the ladder on from it).
    #[test]
    fn the_word_is_not_named_while_the_hold_is_not_served() {
        let src = include_str!("conformance.rs");
        assert!(
            !src.contains("room_moderation::FEATURE"),
            "conformance names room:moderation while the read path holds nothing"
        );
    }
}
