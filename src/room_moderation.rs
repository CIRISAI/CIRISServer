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
//! | `POST /v1/chat/{id}/items/{item}/remove` `{"why"}` | a moderator | the item is gone for everybody, deleted after 30 days (`crate::rooms::takedown`) |
//! | `POST /v1/chat/{id}/items/{item}/appeal` `{"grounds"?}` | who wrote it | another moderator looks at the removal again (`crate::rooms::appeal`) |
//! | `POST /v1/chat/{id}/items/{item}/appeal/decide` `{"bring_back"}` | another moderator | it is there again for everybody, or stays removed |
//! | `GET /v1/chat/{id}/items/{item}/moderation` | a member, or a delegate with `chat_read` | the flags on the item as persist reads them |
//! | `GET /v1/chat/{id}/reports` | a member, or a delegate with `chat_read` | the open reports: about what, by whom, until when, the caller's own vote |
//! | `POST /v1/chat/{id}/reports/{report}/answer` `{"answer", "as_member"}` | a member | `keep` or `remove`: a vote, or a moderator's word that settles it |
//! | `POST /v1/chat/{id}/acts/{act}/object` `{"why"}` | a member | an objection to what a moderator did |
//! | `POST /v1/chat/{id}/answers/{row}/take-back` | a member | their own vote on a report, or objection to an act, is withdrawn |
//! | `GET /v1/chat/{id}/flags` | a member, or a delegate with `chat_read` | every flagged item of the room with its flags (who, class, when, cleared) |
//!
//! Every answer is the item's flags as persist reads them after the act
//! (`content_class_flags`: per flag, whether its signer held `moderate` over
//! the room at the head the flag names).
//!
//! THE HOLD (CC 4.5.13, "A moderator's withhold"): every read that returns
//! a room item's content asks [`hold_items`] (or [`holds_of`]) once per
//! page, which asks persist's `ask::moderation::items_view` (63.4.0) through
//! [`held_for_viewer`]. A withheld item keeps its envelope and loses its
//! content; an undecided one is withheld too (fail closed) and shows by itself
//! once it can be decided. The node names [`FEATURE`] since 0.7.9 (see
//! [`FEATURE_NAMED`]).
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
/// when flags HOLD items on its read path (CIRISServer#911, 2026-12-18).
pub const FEATURE: &str = "room:moderation";

/// The word for the members' part (CC 4.5.13): any member reports an item, the room
/// votes, and members can object to what a moderator did. Since 0.7.14.
pub const FEATURE_MEMBERS: &str = "room:members-decide";

/// `features` word: a moderator removes an item for everybody.
pub const FEATURE_REMOVE: &str = "room:remove-for-everybody";

/// `features` word: who wrote what was removed asks another moderator to look again.
pub const FEATURE_APPEAL: &str = "room:appeal";

/// `features` word: a group without a moderator chooses one, and takes the duty from one.
pub const FEATURE_ELECTION: &str = "room:elects-a-moderator";

/// Whether the node names [`FEATURE`]. Since 0.7.9. The ruling (Eric, through
/// the Client, 2026-12-22, CIRISClient#512): the app's moderation screens stay
/// off until moderation is proven on a real node and blocking a person holds
/// first. A block holds since `peer:block` is named, and `flags2` and `flags3`
/// ran on installed builds. The word covers the flag, its clear, the member's
/// own look and the hold. A member's report and vote are [`FEATURE_MEMBERS`].
pub const FEATURE_NAMED: bool = true;

// ─── The hold on the read path ──────────────────────────────────────────────

/// Whether this build holds flagged items on its read path (persist 63.4.0
/// `ask::moderation::items_view`). The word [`FEATURE`] is named with it.
pub const HOLD_IN_FORCE: bool = true;

/// The `unopened_reason` of an item a moderator's flag withholds (the app's
/// token, CIRISClient `UNOPENED_TOKENS`).
pub const WITHHELD: &str = "withheld_by_moderation";

/// The `unopened_reason` of an item the node cannot decide yet (a flag names
/// it and a row the reading needs is not held, or the page could not be
/// read). It is withheld until it can be decided, and shows by itself then.
pub const UNDECIDED: &str = "moderation_undecided";

/// A flag a held item rests on (what the reader needs to decide).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldBy {
    /// The flag row, hex.
    pub flag: String,
    /// Its signer.
    pub flagged_by: String,
    /// Its class (`content_class:{class}`).
    pub class: String,
    /// Its signed instant, ms (0 where the row is not read here).
    pub asserted_at_ms: u64,
}

/// What one reader is shown of one item (CC 4.5.13 with 3.1.9.2), as persist
/// answers it ([`held_for_viewer`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Hold {
    /// In plain view.
    Shown,
    /// Withheld, and this reader's own consent of each of `classes` opens it.
    ShownByChoice {
        /// The classes consented to.
        classes: Vec<String>,
    },
    /// Withheld from this reader: answered as held, not with its content.
    Held {
        /// The withholds that stand. Empty where it is held with none
        /// standing: lifted by the members, voted against, or a report that
        /// closed undefended.
        flags: Vec<HeldBy>,
        /// The classes this reader's own consent must answer to see it.
        /// Empty: no consent opens it (a report that closed undefended).
        classes: Vec<String>,
    },
    /// Cannot be told yet (fail closed: withheld until it can): the rows the
    /// reading waits on, hex. Empty where the whole page could not be read.
    Undecided {
        /// The rows waited on.
        waits: Vec<String>,
    },
}

/// **What `viewer` is shown of each of `items` of `room`**: persist's
/// `ask::moderation::items_view` (63.4.0; CC 4.5.13 "A moderator's
/// withhold"), asked ONCE for the page and mapped. The server composes no
/// verdict: a moderator's flag (any class) hides the item from every reader
/// at once, the author and the moderator included, until its signer
/// withdraws it; a reader's own `view_consent` of the classes asked opens it
/// for that reader alone; a flag by a member with no duty hides nothing by
/// itself. An item no flag names costs persist one index look and is never
/// undecided, so a page of ordinary messages cannot flicker.
///
/// `viewer` is the key that signs the reader's consent in this room: the
/// reader's room key in a private room, the person in a public one
/// ([`RoomsHost::speaker`]); the Kernel counts a consent only where its
/// signer is the viewer.
///
/// A failed page read (a storage failure) answers every item
/// [`Hold::Undecided`]: withheld, never shown on a guess.
pub async fn held_for_viewer(rooms: &RoomsHost, room: &RoomView, items: &[RowId], viewer: &str) -> BTreeMap<RowId, Hold> {
    use ciris_persist::ask::moderation::{items_view, PageItem};
    let undecided_all = |why: String| -> BTreeMap<RowId, Hold> {
        tracing::warn!(room = %room.group, items = items.len(), error = %why, "moderation: the page's hold could not be read; its items are withheld until it can");
        items.iter().map(|i| (*i, Hold::Undecided { waits: Vec::new() })).collect()
    };
    let Some(gid) = ciris_persist::ask::seats::group_id32(&room.group) else {
        return undecided_all(format!("{} is no group id", room.group));
    };
    let now = chrono::Utc::now().timestamp_millis();
    let dir = rooms.engine.federation_directory();
    // An item no flag and no removal names is shown, and with none held here none
    // names one. Persist looks for them in a scan of the whole store, which it carries
    // on at every change: an open chat asks this every few seconds.
    let mut none = true;
    for family in [rooms::flag_family(), rooms::takedown::notice_family()] {
        none &= ciris_persist::ask::rows::rows_by_family(dir.as_ref(), &family).await.is_ok_and(|held| held.is_empty());
    }
    if none {
        return items.iter().map(|i| (*i, Hold::Shown)).collect();
    }
    let page = match items_view(dir.as_ref(), &gid, items, &viewer.to_owned(), now).await {
        Ok(p) => p,
        Err(e) => return undecided_all(e.to_string()),
    };
    let mut out = BTreeMap::new();
    for (id, item) in page {
        let hold = match item {
            PageItem::Shown => Hold::Shown,
            PageItem::ShownByChoice { classes } => Hold::ShownByChoice { classes },
            PageItem::Held { flags, classes } => {
                let mut by = Vec::with_capacity(flags.len());
                for f in flags {
                    // The instant is read only for a held item's flags.
                    let at = match ciris_persist::ask::rows::load_row(dir.as_ref(), &f.id).await {
                        Ok(ciris_persist::ask::rows::Loaded::Row(r)) => r
                            .payload
                            .as_ref()
                            .and_then(|p| p.get_text("asserted_at"))
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0),
                        _ => 0,
                    };
                    by.push(HeldBy {
                        flag: rooms::hex_of(&f.id),
                        flagged_by: f.signer,
                        class: f.class,
                        asserted_at_ms: at,
                    });
                }
                Hold::Held { flags: by, classes }
            }
            PageItem::Undecided { rows } => Hold::Undecided {
                waits: rows.iter().map(rooms::hex_of).collect(),
            },
        };
        out.insert(id, hold);
    }
    out
}

/// The app's object for a moderated item (CIRISClient `RoomModeration`):
/// `flag` the class (the first standing withhold's, else the first class a
/// consent must answer, else null), `flag_attestation_id` and `flagged_by`
/// the first standing withhold's (null where none stands), plus `flags` (every
/// standing withhold), `classes` (what a reveal consents to; empty: no
/// consent opens it), `may_reveal` and `held_reason` (`flag`: a moderator's
/// withhold stands; `gated`: none stands and a consent opens it, after a lift
/// or a vote against; `removed`: no consent opens it; `undecided`).
fn moderation_json(item: &str, flags: &[HeldBy], classes: &[String], withheld: bool, reason: Option<&str>) -> serde_json::Value {
    let first = flags.first();
    serde_json::json!({
        "flag": first.map(|f| f.class.clone()).or_else(|| classes.first().cloned()),
        "item_attestation_id": item,
        "flag_attestation_id": first.map(|f| f.flag.clone()),
        "flagged_by": first.map(|f| f.flagged_by.clone()),
        "flagged_at_ms": first.map(|f| f.asserted_at_ms),
        "flags": flags.iter().map(|f| serde_json::json!({
            "flag_attestation_id": f.flag, "flagged_by": f.flagged_by, "class": f.class, "flagged_at_ms": f.asserted_at_ms,
        })).collect::<Vec<_>>(),
        "classes": classes,
        "may_reveal": withheld && !classes.is_empty(),
        "withheld": withheld,
        "revealed": !withheld,
        "held_reason": reason,
    })
}

/// Whether `hold` keeps an item's content from the reader.
#[must_use]
pub fn withholds(hold: &Hold) -> bool {
    matches!(hold, Hold::Held { .. } | Hold::Undecided { .. })
}

/// Answer one read item (a message's or a file's JSON, keyed by its
/// `attestation_id`) as `hold` says: a withheld item keeps its envelope and
/// loses its content (`body`, `reaction`, `file`, `data_base64`, `name`,
/// `sha256`, `size`), with its `unopened_reason` and `moderation`; an item
/// shown by choice keeps its content and carries `moderation`.
pub(crate) fn apply_hold(v: &mut serde_json::Value, hold: &Hold) {
    let Some(o) = v.as_object_mut() else { return };
    let item = o.get("attestation_id").and_then(|x| x.as_str()).unwrap_or_default().to_owned();
    let (m, reason) = match hold {
        Hold::Shown => return,
        Hold::ShownByChoice { classes } => {
            o.insert("moderation".into(), moderation_json(&item, &[], classes, false, None));
            return;
        }
        Hold::Held { flags, classes } => {
            let why = if !flags.is_empty() {
                "flag"
            } else if classes.is_empty() {
                "removed"
            } else {
                "gated"
            };
            (moderation_json(&item, flags, classes, true, Some(why)), WITHHELD)
        }
        Hold::Undecided { .. } => (moderation_json(&item, &[], &[], true, Some("undecided")), UNDECIDED),
    };
    for k in ["body", "reaction", "file", "data_base64", "name", "sha256", "digest", "size", "format"] {
        if o.contains_key(k) {
            o.insert(k.into(), serde_json::Value::Null);
        }
    }
    o.insert("unopened_reason".into(), serde_json::json!(reason));
    o.insert("moderation".into(), m);
}

/// The reader's key in `room` for [`held_for_viewer`], or the person where
/// the room key is not held here (that reader's read then waits as persist
/// says).
pub(crate) async fn viewer_in(rooms: &RoomsHost, room: &RoomView, person: &str) -> String {
    rooms.speaker(room, person).await.ok().flatten().unwrap_or_else(|| person.to_owned())
}

/// The holds of `ids` for `person` in `room`: one page read.
pub(crate) async fn holds_of(rooms: &RoomsHost, room: &RoomView, person: &str, ids: &[RowId]) -> BTreeMap<RowId, Hold> {
    if ids.is_empty() {
        return BTreeMap::new();
    }
    let viewer = viewer_in(rooms, room, person).await;
    held_for_viewer(rooms, room, ids, &viewer).await
}

/// The read paths' one call: ask [`held_for_viewer`] once for every item of
/// the list (by its `attestation_id`) and answer each as held or not.
pub(crate) async fn hold_items(rooms: &RoomsHost, room: &RoomView, person: &str, items: &mut [serde_json::Value]) {
    let ids: Vec<RowId> = items
        .iter()
        .filter_map(|v| v.get("attestation_id").and_then(|x| x.as_str()).and_then(rooms::row_of_hex))
        .collect();
    let holds = holds_of(rooms, room, person, &ids).await;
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
    // 0.7.8: the item's own room, whichever id of the chat it came with.
    let room = crate::communities::room_of_item(st, owner, id, &row).await?;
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
        Ok(v) => {
            let mut out = view_json(&v, &[]);
            // What the members can still do about a moderator's act.
            match st.rooms.acts_on(&room, &owner.key_id, &row).await {
                Ok(acts) => out["acts"] = serde_json::json!(acts),
                Err(r) => out["acts_reading"] = serde_json::json!(r.reason),
            }
            Json(out).into_response()
        }
        Err(r) => answer(r),
    }
}

/// The room of `id`'s chat that the row `row` is placed in.
async fn room_of_row(st: &ChatState, owner: &Owner, id: &str, row: &str) -> Result<(RoomView, RowId), Response> {
    let Some(row) = rooms::row_of_hex(row) else {
        return Err(malformed(format!("{row:?} is not a row id (64 hex)")));
    };
    let (_, all) = crate::communities::rooms_of_chat(st, owner, id).await?;
    let of = st.rooms.placed_in(&row).await.map_err(answer)?;
    match all.into_iter().find(|r| of.as_deref() == Some(r.group.as_str())) {
        Some(r) => Ok((r, row)),
        None => Err(answer(Refusal::new(404, "moderation.item_not_found", format!("{} is not in this chat", rooms::hex_of(&row))))),
    }
}

/// `GET /v1/chat/{id}/reports`.
async fn reports(State(st): State<ChatState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let owner = match require_owner(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    if let Some(r) = require_verb(&owner, CapabilityVerb::ChatRead, "moderation.delegation_denied") {
        return r;
    }
    let (room, all) = match crate::communities::rooms_of_chat(&st, &owner, &id).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let (mut open, mut waiting, mut i_moderate) = (Vec::new(), 0, false);
    for r in &all {
        match st.rooms.reports(r, &owner.key_id).await {
            Ok(x) => {
                i_moderate |= x.i_moderate && r.group == room.group;
                waiting += x.not_readable_yet;
                open.extend(x.reports);
            }
            Err(e) => return answer(e),
        }
    }
    Json(serde_json::json!({
        "community_id": room.group,
        "reports": open,
        "not_readable_yet": waiting,
        "i_moderate": i_moderate,
    }))
    .into_response()
}

#[derive(serde::Deserialize)]
struct AnswerBody {
    answer: String,
    /// A moderator's answer is one vote and no decision.
    #[serde(default)]
    as_member: bool,
}

/// `POST /v1/chat/{id}/items/{item}/remove`.
async fn remove(State(st): State<ChatState>, headers: HeaderMap, Path((id, item)): Path<(String, String)>, body: axum::body::Bytes) -> Response {
    let (owner, pen) = match actor(&st, &headers).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let b = if body.is_empty() { Ok(ObjectBody::default()) } else { serde_json::from_slice::<ObjectBody>(&body) };
    let Ok(b) = b else {
        return malformed("the body is {\"why\"?: string}");
    };
    let (room, row) = match room_and_item(&st, &owner, &id, &item).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    wrote(&room, st.rooms.take_down(&room, &pen, &row, b.why.as_deref()).await.map(|r| vec![r]))
}

/// `POST /v1/chat/{id}/items/{item}/appeal`.
async fn appeal(State(st): State<ChatState>, headers: HeaderMap, Path((id, item)): Path<(String, String)>, body: axum::body::Bytes) -> Response {
    #[derive(serde::Deserialize, Default)]
    struct Appeal {
        grounds: Option<String>,
    }
    let (owner, pen) = match actor(&st, &headers).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let b = if body.is_empty() { Ok(Appeal::default()) } else { serde_json::from_slice::<Appeal>(&body) };
    let known = ciris_persist::ask::produce::RECONSIDERATION_GROUNDS;
    let grounds = b.ok().map(|b| b.grounds.unwrap_or_else(|| "procedural_error".to_owned())).filter(|g| known.contains(&g.as_str()));
    let Some(grounds) = grounds else {
        return malformed(format!("the body is {{\"grounds\"?: one of {known:?}}}"));
    };
    let (room, row) = match room_and_item(&st, &owner, &id, &item).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    wrote(&room, st.rooms.appeal(&room, &pen, &row, &grounds).await)
}

/// `POST /v1/chat/{id}/items/{item}/appeal/decide`.
async fn decide_appeal(State(st): State<ChatState>, headers: HeaderMap, Path((id, item)): Path<(String, String)>, body: axum::body::Bytes) -> Response {
    #[derive(serde::Deserialize)]
    struct Decision {
        bring_back: bool,
    }
    let (owner, pen) = match actor(&st, &headers).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let Ok(b) = serde_json::from_slice::<Decision>(&body) else {
        return malformed("the body is {\"bring_back\": bool}");
    };
    let (room, row) = match room_and_item(&st, &owner, &id, &item).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    wrote(&room, st.rooms.decide_appeal(&room, &pen, &row, b.bring_back).await)
}

/// What an act wrote.
fn wrote(room: &RoomView, r: Result<Vec<RowId>, Refusal>) -> Response {
    match r {
        Ok(rows) => Json(serde_json::json!({
            "community_id": room.group,
            "written": rows.iter().map(rooms::hex_of).collect::<Vec<_>>(),
        }))
        .into_response(),
        Err(r) => answer(r),
    }
}

async fn answer_report(State(st): State<ChatState>, headers: HeaderMap, Path((id, report)): Path<(String, String)>, body: axum::body::Bytes) -> Response {
    use crate::rooms::members_check::Answer;
    let (owner, pen) = match actor(&st, &headers).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let b = serde_json::from_slice::<AnswerBody>(&body).ok();
    let (said, as_member) = match b.as_ref().map(|b| (b.answer.trim(), b.as_member)) {
        Some(("keep", m)) => (Answer::Keep, m),
        Some(("remove", m)) => (Answer::Remove, m),
        _ => return malformed("the body is {\"answer\": \"keep\" | \"remove\", \"as_member\"?: bool}"),
    };
    let (room, row) = match room_of_row(&st, &owner, &id, &report).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    wrote(&room, st.rooms.answer_report(&room, &pen, &row, said, as_member).await)
}

#[derive(Default, serde::Deserialize)]
struct ObjectBody {
    #[serde(default)]
    why: Option<String>,
}

async fn object(State(st): State<ChatState>, headers: HeaderMap, Path((id, act)): Path<(String, String)>, body: axum::body::Bytes) -> Response {
    let (owner, pen) = match actor(&st, &headers).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let b = if body.is_empty() { Ok(ObjectBody::default()) } else { serde_json::from_slice::<ObjectBody>(&body) };
    let Ok(b) = b else {
        return malformed("the body is {\"why\"?: string}");
    };
    let (room, row) = match room_of_row(&st, &owner, &id, &act).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    wrote(&room, st.rooms.object(&room, &pen, &row, b.why.as_deref()).await.map(|r| vec![r]))
}

async fn take_back(State(st): State<ChatState>, headers: HeaderMap, Path((id, of)): Path<(String, String)>) -> Response {
    let (owner, pen) = match actor(&st, &headers).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let (room, row) = match room_of_row(&st, &owner, &id, &of).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    wrote(&room, st.rooms.take_back(&room, &pen, &row).await)
}

/// How often a device looks at what it owes the count of the reports.
const COUNT_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

/// [`RoomsHost::settle_reports`], the takedowns a room decided and the days of its votes for
/// a moderator, by themselves.
pub(crate) fn spawn_count(st: ChatState) -> tokio::task::JoinHandle<()> {
    crate::workload::spawn_loop("room_reports", async move {
        let mut over = BTreeMap::new();
        loop {
            tokio::select! {
                () = crate::node_control::stopping() => break,
                () = tokio::time::sleep(COUNT_EVERY) => {}
            }
            if let Err(e) = st.rooms.settle_takedowns(chrono::Utc::now().timestamp_millis()).await {
                tracing::debug!(reason = e.reason, detail = %e.detail, "moderation: what was removed is looked at again later");
            }
            let Ok(node) = crate::node_key::this_node_id(&st.engine).await else { continue };
            let Ok(Some(person)) = crate::auth::ownership::node_owner(&st.engine, &node).await else { continue };
            let Some(pen) = crate::block_everywhere::pen_here(&st.engine, &st.rooms, &st.user_seed_dir, &node, &person).await else { continue };
            if let Err(e) = st.rooms.settle_reports(&pen, &mut over, chrono::Utc::now().timestamp_millis()).await {
                tracing::debug!(reason = e.reason, detail = %e.detail, "reports: looked at again later");
            }
            if let Err(e) = st.rooms.settle_elections(&pen, chrono::Utc::now().timestamp_millis()).await {
                tracing::debug!(reason = e.reason, detail = %e.detail, "votes for a moderator: looked at again later");
            }
        }
    })
}

/// `GET /v1/chat/{id}/flags`: every flagged item of the room, with its flags
/// (who flagged what, the class, when, cleared or not), so the app can show
/// who flagged what, for a moderator's own list.
async fn room_flags(State(st): State<ChatState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let owner = match require_owner(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    if let Some(r) = require_verb(&owner, CapabilityVerb::ChatRead, "moderation.delegation_denied") {
        return r;
    }
    let (room, all) = match crate::communities::rooms_of_chat(&st, &owner, &id).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let mut items = Vec::new();
    for r in &all {
        match st.rooms.room_flags(r).await {
            Ok(i) => items.extend(i),
            Err(e) => return answer(e),
        }
    }
    Json(serde_json::json!({
        "community_id": room.group,
        "items": items,
        "hold_served": HOLD_IN_FORCE,
    }))
    .into_response()
}

/// The routes, merged into the chat router (they share its state).
pub(crate) fn routes() -> Router<ChatState> {
    use axum::routing::{get, post};
    Router::new()
        .route("/v1/chat/{community_id}/flags", get(room_flags))
        .route("/v1/chat/{community_id}/reports", get(reports))
        .route("/v1/chat/{community_id}/reports/{report_id}/answer", post(answer_report))
        .route("/v1/chat/{community_id}/acts/{act_id}/object", post(object))
        .route("/v1/chat/{community_id}/answers/{row_id}/take-back", post(take_back))
        .route("/v1/chat/{community_id}/items/{item_id}/flag", post(flag))
        .route("/v1/chat/{community_id}/items/{item_id}/clear", post(clear))
        .route("/v1/chat/{community_id}/items/{item_id}/remove", post(remove))
        .route("/v1/chat/{community_id}/items/{item_id}/appeal", post(appeal))
        .route("/v1/chat/{community_id}/items/{item_id}/appeal/decide", post(decide_appeal))
        .route("/v1/chat/{community_id}/items/{item_id}/reveal", post(reveal))
        .route("/v1/chat/{community_id}/items/{item_id}/hide", post(hide))
        .route("/v1/chat/{community_id}/items/{item_id}/moderation", get(read))
}

#[cfg(test)]
mod tests {
    use super::{apply_hold, withholds, HeldBy, Hold, FEATURE, FEATURE_NAMED, HOLD_IN_FORCE, UNDECIDED, WITHHELD};

    fn by() -> HeldBy {
        HeldBy {
            flag: "f".repeat(64),
            flagged_by: "carol-room-key".into(),
            class: "infohazard".into(),
            asserted_at_ms: 1_000,
        }
    }

    fn msg() -> serde_json::Value {
        serde_json::json!({
            "attestation_id": "a".repeat(64), "body": "hello", "reaction": null,
            "file": {"name": "x"}, "unopened_reason": null, "status": "live",
        })
    }

    /// A held message keeps its envelope, loses its words, and says why in the
    /// app's words (`withheld_by_moderation`, `RoomModeration`).
    #[test]
    fn a_held_item_is_answered_as_held_not_with_its_content() {
        let mut m = msg();
        apply_hold(&mut m, &Hold::Held { flags: vec![by()], classes: vec!["infohazard".into()] });
        assert_eq!(m["body"], serde_json::Value::Null);
        assert_eq!(m["file"], serde_json::Value::Null);
        assert_eq!(m["status"], "live");
        assert_eq!(m["unopened_reason"], WITHHELD);
        assert_eq!(m["moderation"]["withheld"], true);
        assert_eq!(m["moderation"]["revealed"], false);
        assert_eq!(m["moderation"]["flag"], "infohazard");
        assert_eq!(m["moderation"]["flagged_by"], "carol-room-key");
        assert_eq!(m["moderation"]["flag_attestation_id"], "f".repeat(64));
        assert_eq!(m["moderation"]["held_reason"], "flag");
        assert_eq!(m["moderation"]["may_reveal"], true);
        assert_eq!(m["moderation"]["item_attestation_id"], "a".repeat(64));
        // A file read: its bytes and its name go too.
        let mut f = serde_json::json!({"attestation_id": "b".repeat(64), "data_base64": "AAAA", "name": "n"});
        apply_hold(&mut f, &Hold::Held { flags: vec![by()], classes: vec!["infohazard".into()] });
        assert_eq!(f["data_base64"], serde_json::Value::Null);
        assert_eq!(f["name"], serde_json::Value::Null);
    }

    /// Held with no standing withhold: after a lift or a vote against
    /// (`gated`, a consent opens it), or a report closed undefended
    /// (`removed`, nothing opens it). No flag is named.
    #[test]
    fn held_with_no_standing_flag_names_its_reason_and_no_flag() {
        let mut g = msg();
        apply_hold(&mut g, &Hold::Held { flags: vec![], classes: vec!["infohazard".into()] });
        assert_eq!(g["moderation"]["held_reason"], "gated");
        assert_eq!(g["moderation"]["flag"], "infohazard");
        assert_eq!(g["moderation"]["flag_attestation_id"], serde_json::Value::Null);
        assert_eq!(g["moderation"]["flagged_by"], serde_json::Value::Null);
        assert_eq!(g["moderation"]["may_reveal"], true);
        let mut r = msg();
        apply_hold(&mut r, &Hold::Held { flags: vec![], classes: vec![] });
        assert_eq!(r["moderation"]["held_reason"], "removed");
        assert_eq!(r["moderation"]["flag"], serde_json::Value::Null);
        assert_eq!(r["moderation"]["may_reveal"], false);
        assert_eq!(r["body"], serde_json::Value::Null);
    }

    /// Undecided fails closed: withheld with its own reason.
    #[test]
    fn an_undecided_item_is_withheld_with_its_own_reason() {
        let mut m = msg();
        let h = Hold::Undecided { waits: vec!["c".repeat(64)] };
        assert!(withholds(&h));
        apply_hold(&mut m, &h);
        assert_eq!(m["body"], serde_json::Value::Null);
        assert_eq!(m["unopened_reason"], UNDECIDED);
        assert_eq!(m["moderation"]["held_reason"], "undecided");
        assert_eq!(m["moderation"]["may_reveal"], false);
    }

    /// Shown by the reader's own choice: the content stays and the class is
    /// named. Shown changes nothing.
    #[test]
    fn only_a_withheld_item_loses_its_content() {
        let orig = msg();
        let mut m = orig.clone();
        apply_hold(&mut m, &Hold::ShownByChoice { classes: vec!["infohazard".into()] });
        assert_eq!(m["body"], "hello");
        assert_eq!(m["moderation"]["revealed"], true);
        assert_eq!(m["moderation"]["withheld"], false);
        assert_eq!(m["moderation"]["flag"], "infohazard");
        let mut m = orig.clone();
        apply_hold(&mut m, &Hold::Shown);
        assert_eq!(m, orig);
        assert!(!withholds(&Hold::Shown));
    }

    /// The hold is in force on this build (persist 63.4.0 `items_view`).
    #[test]
    fn the_hold_is_in_force_on_this_build() {
        assert!(HOLD_IN_FORCE);
    }

    /// The word the app turns moderation back on from (CIRISServer#911,
    /// 2026-12-18), spelled as the app reads it.
    #[test]
    fn the_feature_word_is_the_apps() {
        assert_eq!(FEATURE, "room:moderation");
    }

    /// The node names the word only once [`FEATURE_NAMED`] says so; the hold
    /// is in force either way (CIRISClient#512 turns the ladder on from it).
    #[test]
    fn the_word_is_named_only_when_ruled() {
        let src = include_str!("conformance.rs");
        assert_eq!(src.contains("room_moderation::FEATURE"), FEATURE_NAMED);
    }
}
