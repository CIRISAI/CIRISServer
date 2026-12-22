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
//! | `POST /v1/chat/{id}/items/{item}/hide` | a member | a withdrawal of the member's own standing consents on the item: held again (CC 4.5.13) |
//! | `GET /v1/chat/{id}/items/{item}/moderation` | a member, or a delegate with `chat_read` | the flags on the item as persist reads them |
//! | `GET /v1/chat/{id}/flags` | a member, or a delegate with `chat_read` | every flagged item of the room with its flags (who, class, when, cleared) |
//!
//! Every answer is the item's flags as persist reads them after the act
//! (`content_class_flags`: per flag, whether its signer held `moderate` over
//! the room at the head the flag names).
//!
//! THE HOLD (a member's read answering a flagged item as held until that
//! member chooses to see it) is wired and NOT IN FORCE: every read that
//! returns a room item's content (`GET /v1/chat/{id}/messages`, `…/files`,
//! `…/files/{row}`, `/v1/files/{row}` and `/meta`) asks [`hold_items`] once
//! per list, which asks [`held_for_viewer`]. That one function waits on a
//! persist reading of a moderator's withhold for one reader (see its
//! comment); until it lands [`HOLD_IN_FORCE`] is false, every item is shown
//! as before, the node warns once at start, and it does not name [`FEATURE`]
//! in `features` of `GET /v1/federation/conformance` (the app keeps the
//! moderation ladder off, CIRISClient#512). The drive and notes read only the
//! person's self rooms of one seat, where nobody else flags, and do not ask.
#![allow(clippy::result_large_err)]

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};

use crate::auth::gate::CapabilityVerb;
use crate::auth::refusal::refuse;
use crate::contacts_chat::{require_owner, require_verb, ChatState, Owner};
use ciris_persist::federation::edition2::names::RowId;

use std::collections::BTreeMap;

use crate::rooms::{self, ItemFlagsView, Refusal, RoomView, RoomsHost, Writer};

/// The word a node names in `features` of `GET /v1/federation/conformance`
/// when flags HOLD items on its read path (CIRISServer#911, 2026-12-18). Not
/// named yet: see the module.
pub const FEATURE: &str = "room:moderation";

// ─── The hold on the read path (the seam) ───────────────────────────────────

/// Whether this build holds flagged items on its read path. False until
/// persist presents the reading [`held_for_viewer`] waits for; the word
/// [`FEATURE`] is named only when this is true.
pub const HOLD_IN_FORCE: bool = false;

/// The flag a held item rests on (what the reader needs to decide).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldBy {
    /// The flag row, hex.
    pub flag: String,
    /// Its signer.
    pub flagged_by: String,
    /// Its class (`content_class:{class}`).
    pub class: String,
    /// Its signed instant, ms.
    pub asserted_at_ms: u64,
}

/// What one reader is shown of one item (CC 4.5.13 with 3.1.9.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Hold {
    /// In plain view.
    Shown,
    /// Withheld from this reader: answered as held, not with its content.
    Held(HeldBy),
    /// Withheld, and this reader's own consent to see it stands.
    ShownByChoice(HeldBy),
    /// Not decided yet: the rows the reading waits on, hex. Shown as today.
    Undecided {
        /// The rows waited on.
        waits: Vec<String>,
    },
    /// This build has no reading to ask (see [`HOLD_IN_FORCE`]). Shown as today.
    NotServed,
}

/// **What `viewer` (a person) is shown of each of `items` of `room`**: the
/// one place the read paths ask, once per list.
///
/// PERSIST-PENDING(item-withheld-for-viewer, CIRISServer#1035): this waits
/// for persist to present the Kernel's reading of a moderator's withhold for
/// one reader, over many items of one room in one call, of the form
/// `(dir, room, items, viewer person, now_ms) -> per item: Shown | Held {
/// flag, signer, class, asserted_at } | ShownByChoice { … } | Undecided {
/// waits }`, the flag row's id in each held answer. The rule (CC 4.5.13, the
/// Constitution's ruling of 2026-12-22): a `content_class:{class}` row
/// against the item at the room's scope, signed by a holder of `moderate`
/// over the room at the head the row names (`content_class_flags`'s
/// `by_moderator`), is a withhold, of EVERY class, `reported` included:
/// immediate, with no window. The same row by a member with no such duty is a
/// proposal and holds nothing here. A withhold ends only by its own signer's
/// withdrawal or by the members' lift, and after a lift the item stays gated;
/// a second moderator's row is a second withhold, not an end. While a
/// withhold stands the item is shown to a reader only where that reader's own
/// `view_consent:{class}` of the flag's class naming the item stands (the
/// Kernel's `moderation::held_for`); its withdrawal withholds it again.
/// Persist v63.3.0 has neither: `item_view` reads a flag only as a
/// members' report (`report_state` passes no withhold), `view_of` is
/// private, and the Kernel's `seat::act_in_force` reads a content_class row
/// as concluded only (0.8.3 and 0.8.4). The server composes no verdict of
/// its own here (a second implementation of the rule): until the reading
/// exists every item answers [`Hold::NotServed`] and is shown as before.
pub async fn held_for_viewer(rooms: &RoomsHost, room: &RoomView, items: &[RowId], viewer: &str) -> BTreeMap<RowId, Hold> {
    let _ = (rooms, room, viewer);
    items.iter().map(|i| (*i, Hold::NotServed)).collect()
}

/// The app's shape for a flagged item (CIRISClient `RoomModeration`).
fn moderation_json(item: &str, by: &HeldBy, withheld: bool) -> serde_json::Value {
    serde_json::json!({
        "flag": by.class,
        "item_attestation_id": item,
        "flag_attestation_id": by.flag,
        "flagged_by": by.flagged_by,
        "flagged_at_ms": by.asserted_at_ms,
        "withheld": withheld,
        "revealed": !withheld,
    })
}

/// Answer one read item (a message's or a file's JSON, keyed by its
/// `attestation_id`) as `hold` says: a held item keeps its envelope and
/// loses its content (`body`, `reaction`, `file`, `data_base64`), with
/// `unopened_reason: withheld_by_moderation` and the flag it rests on; an
/// item shown by choice carries the flag and its content.
pub(crate) fn apply_hold(v: &mut serde_json::Value, hold: &Hold) {
    let Some(o) = v.as_object_mut() else { return };
    let item = o.get("attestation_id").and_then(|x| x.as_str()).unwrap_or_default().to_owned();
    match hold {
        Hold::Held(by) => {
            for k in ["body", "reaction", "file", "data_base64"] {
                if o.contains_key(k) {
                    o.insert(k.into(), serde_json::Value::Null);
                }
            }
            o.insert("unopened_reason".into(), serde_json::json!("withheld_by_moderation"));
            o.insert("moderation".into(), moderation_json(&item, by, true));
        }
        Hold::ShownByChoice(by) => {
            o.insert("moderation".into(), moderation_json(&item, by, false));
        }
        Hold::Shown | Hold::Undecided { .. } | Hold::NotServed => {}
    }
}

/// The read paths' one call: ask [`held_for_viewer`] once for every item of
/// the list (by its `attestation_id`) and answer each as held or not.
pub(crate) async fn hold_items(rooms: &RoomsHost, room: &RoomView, viewer: &str, items: &mut [serde_json::Value]) {
    if !HOLD_IN_FORCE {
        return;
    }
    let ids: Vec<RowId> = items
        .iter()
        .filter_map(|v| v.get("attestation_id").and_then(|x| x.as_str()).and_then(rooms::row_of_hex))
        .collect();
    if ids.is_empty() {
        return;
    }
    let holds = held_for_viewer(rooms, room, &ids, viewer).await;
    for v in items.iter_mut() {
        let id = v.get("attestation_id").and_then(|x| x.as_str()).and_then(rooms::row_of_hex);
        if let Some(h) = id.and_then(|i| holds.get(&i)) {
            apply_hold(v, h);
        }
    }
}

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
        "hold_served": HOLD_IN_FORCE,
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
                "hold_served": HOLD_IN_FORCE,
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

async fn hide(State(st): State<ChatState>, headers: HeaderMap, Path((id, item)): Path<(String, String)>) -> Response {
    let (owner, pen) = match actor(&st, &headers).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let (room, row) = match room_and_item(&st, &owner, &id, &item).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    match st.rooms.hide_item(&room, &pen, &row).await {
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

/// `GET /v1/chat/{id}/flags`: every flagged item of the room, with its flags
/// (who flagged what, the class, when, cleared or not), so the app can show
/// a moderator's flag while nothing is held.
async fn room_flags(State(st): State<ChatState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let owner = match require_owner(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    if let Some(r) = require_verb(&owner, CapabilityVerb::ChatRead, "moderation.delegation_denied") {
        return r;
    }
    let room = match crate::communities::room_as_member(&st, &owner, &id).await {
        Ok(r) => r,
        Err(r) => return r,
    };
    match st.rooms.room_flags(&room).await {
        Ok(items) => Json(serde_json::json!({
            "community_id": room.group,
            "items": items,
            "hold_served": HOLD_IN_FORCE,
        }))
        .into_response(),
        Err(r) => answer(r),
    }
}

/// The routes, merged into the chat router (they share its state).
pub(crate) fn routes() -> Router<ChatState> {
    use axum::routing::{get, post};
    if !HOLD_IN_FORCE {
        tracing::warn!(
            "room moderation: flags are written and read, and hold nothing on the read path: persist has no \
             reading of a moderator's withhold for one reader yet (CIRISServer#1035); room:moderation is not named"
        );
    }
    Router::new()
        .route("/v1/chat/{community_id}/flags", get(room_flags))
        .route("/v1/chat/{community_id}/items/{item_id}/flag", post(flag))
        .route("/v1/chat/{community_id}/items/{item_id}/clear", post(clear))
        .route("/v1/chat/{community_id}/items/{item_id}/reveal", post(reveal))
        .route("/v1/chat/{community_id}/items/{item_id}/hide", post(hide))
        .route("/v1/chat/{community_id}/items/{item_id}/moderation", get(read))
}

#[cfg(test)]
mod tests {
    use super::{apply_hold, HeldBy, Hold, FEATURE, HOLD_IN_FORCE};

    fn by() -> HeldBy {
        HeldBy {
            flag: "f".repeat(64),
            flagged_by: "carol-room-key".into(),
            class: "infohazard".into(),
            asserted_at_ms: 1_000,
        }
    }

    /// A held message keeps its envelope, loses its words, and says why in the
    /// app's words (`withheld_by_moderation`, `RoomModeration`).
    #[test]
    fn a_held_item_is_answered_as_held_not_with_its_content() {
        let mut m = serde_json::json!({
            "attestation_id": "a".repeat(64), "body": "hello", "reaction": null,
            "file": {"name": "x"}, "unopened_reason": null, "status": "live",
        });
        apply_hold(&mut m, &Hold::Held(by()));
        assert_eq!(m["body"], serde_json::Value::Null);
        assert_eq!(m["file"], serde_json::Value::Null);
        assert_eq!(m["status"], "live");
        assert_eq!(m["unopened_reason"], "withheld_by_moderation");
        assert_eq!(m["moderation"]["withheld"], true);
        assert_eq!(m["moderation"]["revealed"], false);
        assert_eq!(m["moderation"]["flag"], "infohazard");
        assert_eq!(m["moderation"]["flagged_by"], "carol-room-key");
        assert_eq!(m["moderation"]["item_attestation_id"], "a".repeat(64));
        // A file read: its bytes go too.
        let mut f = serde_json::json!({"attestation_id": "b".repeat(64), "data_base64": "AAAA", "name": "n"});
        apply_hold(&mut f, &Hold::Held(by()));
        assert_eq!(f["data_base64"], serde_json::Value::Null);
    }

    /// Shown by the reader's own choice: the content stays, the flag is named.
    /// Shown, undecided and not served change nothing.
    #[test]
    fn only_a_held_item_loses_its_content() {
        let orig = serde_json::json!({"attestation_id": "a".repeat(64), "body": "hello"});
        let mut m = orig.clone();
        apply_hold(&mut m, &Hold::ShownByChoice(by()));
        assert_eq!(m["body"], "hello");
        assert_eq!(m["moderation"]["revealed"], true);
        assert_eq!(m["moderation"]["withheld"], false);
        for h in [Hold::Shown, Hold::Undecided { waits: vec!["c".repeat(64)] }, Hold::NotServed] {
            let mut m = orig.clone();
            apply_hold(&mut m, &h);
            assert_eq!(m, orig, "{h:?}");
        }
    }

    /// The word is named only with the hold in force.
    #[test]
    fn the_hold_is_not_in_force_on_this_build() {
        assert!(!HOLD_IN_FORCE, "turn this test over with the persist reading (CIRISServer#1035)");
    }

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
