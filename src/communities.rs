//! **Rooms and chat over HTTP (0.6 rev 6)**: the 0.5 routes, on
//! [`crate::rooms`] (persist's producers and reads, edge's room keys and
//! mailbox). The JSON keeps its 0.5 shapes; every field that changed or was
//! added is listed in `FSD/SERVER_0_6_REV6_ROOMS_CHAT.md` for the client.
//!
//! | route | verb |
//! |---|---|
//! | `POST /v1/communities` | found a room (`private` defaults true) |
//! | `GET /v1/communities` | the rooms the caller is seated in |
//! | `GET /v1/communities/{id}` | one room |
//! | `POST /v1/communities/{id}/invites` (`…/members` alias) | invite: a sealed envelope |
//! | `GET /v1/communities/{id}/invites` | the invitations sent from this device, each with what became of it |
//! | `DELETE /v1/communities/{id}/members/{key_id}` | counted removal (the room's keys rotate) |
//! | `POST /v1/communities/{id}/leave` | resignation; never refused for the room's state or the person's key (CIRISServer#1071) |
//! | `POST /v1/communities/{id}/join` | a public room's open door |
//! | `POST /v1/chat` | a two-person private room: found + invite |
//! | `GET/POST /v1/chat/{id}/messages` | read / send (text, reply, reaction, small file) |
//! | `POST /v1/chat/{id}/messages/{row}/{supersede,withdraw,recant}` | revise an own message |
//! | `GET/POST /v1/chat/{id}/files`, `GET …/files/{row}` | room files (`file:v1` rows) |
//! | `GET /v1/chat/{id}/pending` | pending widenings / removals this person may voice (rev 14) |
//! | `POST /v1/chat/{id}/pending/{row}/voice` | add this person's voice (`further_voice`) (rev 14) |
//! | `GET /v1/self/invites`, `POST …/{room}/{accept,decline}` | the invitee's inbox |
//! | `GET /v1/self/device-rows` | the signed rows introducing the person's device here (key records, the device occurrence carrying `room_binding_xwing_pubkey`) |
#![allow(clippy::result_large_err)]

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use base64::Engine as _;
use serde::Deserialize;

use ciris_verify_core::cde::Value;

use crate::auth::gate::CapabilityVerb;
use crate::auth::refusal::refuse;
use crate::contacts_chat::{bearer_of, require_owner, require_verb, ChatState, Owner};
use crate::rooms::{self, Message, Refusal, RoomView, Writer};
use crate::shared_read::{tagged, unless_held};

/// Longest room name accepted.
const MAX_NAME_CHARS: usize = 200;

fn answer(r: Refusal) -> Response {
    let code = StatusCode::from_u16(r.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    match r.arriving {
        // A file on its way: how much of it is here, so that an app can say so.
        Some((received, size)) => crate::auth::refusal::refuse_with(
            code,
            r.reason,
            r.detail,
            serde_json::json!({ "received": received, "size": size }),
        ),
        None => refuse(code, r.reason, r.detail),
    }
}

fn malformed(detail: impl Into<String>) -> Response {
    refuse(StatusCode::BAD_REQUEST, "community.malformed", detail)
}

/// Every read: an owner session, or a delegate granted `chat_read`.
async fn reader(st: &ChatState, headers: &HeaderMap) -> Result<Owner, Response> {
    let owner = require_owner(st, headers).await?;
    if let Some(r) = require_verb(&owner, CapabilityVerb::ChatRead, "community.delegation_denied") {
        return Err(r);
    }
    Ok(owner)
}

/// Every write: an owner session (never a delegate) and the person's pen.
async fn writer(st: &ChatState, headers: &HeaderMap) -> Result<(Owner, Writer), Response> {
    let owner = author(st, headers).await?;
    let pen = chat_pen_of(st, headers, &owner).await?;
    Ok((owner, pen))
}

/// [`writer`]'s gate without the pen: an owner session, never a delegate.
async fn author(st: &ChatState, headers: &HeaderMap) -> Result<Owner, Response> {
    let owner = require_owner(st, headers).await?;
    if let Some(r) = require_verb(
        &owner,
        CapabilityVerb::ChatAuthor,
        "community.delegate_may_not_author",
    ) {
        return Err(r);
    }
    Ok(owner)
}

/// The pen a chat act is signed with: the person's own ([`pen_of`]), or on a
/// device added later, which never holds the person's key, that device's
/// key as a key of the person (CIRISServer#951,
/// `RoomsHost::seated_device_pen`). Consent and other owner acts keep
/// [`pen_of`].
pub(crate) async fn chat_pen_of(st: &ChatState, headers: &HeaderMap, owner: &Owner) -> Result<Writer, Response> {
    match person_pen(st, headers, owner).await {
        Ok(w) => Ok(w),
        // The refusal is made (and logged) only when there is no device pen
        // either: a device added later has no person key by design.
        Err(why) => match st.rooms.seated_device_pen(&owner.key_id).await {
            Ok(Some(w)) => Ok(w),
            _ => Err(refuse(StatusCode::FORBIDDEN, "community.author_signer_unavailable", why)),
        },
    }
}

pub(crate) async fn pen_of(st: &ChatState, headers: &HeaderMap, owner: &Owner) -> Result<Writer, Response> {
    person_pen(st, headers, owner)
        .await
        .map_err(|why| refuse(StatusCode::FORBIDDEN, "community.author_signer_unavailable", why))
}

/// The person's own pen on this node, or why it cannot be opened (the
/// detail of the caller's refusal).
pub(crate) async fn person_pen(st: &ChatState, headers: &HeaderMap, owner: &Owner) -> Result<Writer, String> {
    let capsule = crate::owner_signer_capsule::acquire(
        &st.engine,
        bearer_of(headers),
        &owner.key_id,
        st.user_seed_dir.clone(),
    )
    .await
    .map_err(|e| {
        format!(
            "a room row is signed by the person who writes it, and this node cannot wield that \
             identity right now: {e}"
        )
    })?;
    let w = Writer::of(capsule.local_signer_arc()).await.map_err(|e| e.to_string())?;
    if w.iss() != owner.key_id {
        return Err(format!(
            "the pen this node opened speaks for {}, not for the owner {}",
            w.iss(),
            owner.key_id
        ));
    }
    Ok(w)
}

/// A READ route's mail read: it wakes the mail loop and answers from what the
/// node holds; it never runs or waits for a mail pass. Owner's phone,
/// 2026-12-21: the room list queued behind the pass for 10 to 30 s after a
/// start, and took about 5.5 s on every call after two hours.
async fn read_mail_unless_busy(st: &ChatState, headers: &HeaderMap, owner: &Owner) {
    if owner.caller.actor.is_some() {
        return;
    }
    // The mail is read by the mail loop, woken now, never inside a read, and
    // a read opens NO PEN: opening the owner's key cost every read about
    // 0.7 s on a TPM-sealed home and repeated key imports on a phone (the
    // agent's measurement on 0.7.6's second test build, 2026-12-22). The loop
    // holds the pen and settles a crossed chat of two after its pass.
    if crate::room_mail::running() {
        crate::room_mail::wake();
        return;
    }
    // No mail loop in this process (a bare engine, as in the two-node
    // tests): the read reads, with the pen it then has to open.
    if let Ok(w) = chat_pen_of(st, headers, owner).await {
        if let Err(e) = st.rooms.read_mail_if_idle(&w).await {
            tracing::info!(error = %e, "rooms: mail not read");
        }
        settle_pair_races(st, &owner.key_id, &w).await;
    }
}

/// Read the mailbox before a write, with the pen the write already opened.
/// Until 0.7.7 this opened the owner's key a second time, so every message
/// sent paid for two opens (tests/key_open_totals.rs, CIRISServer#1090). A
/// delegate has no pen, and its mail waits.
async fn read_mail(st: &ChatState, owner: &Owner, pen: &Writer) {
    if owner.caller.actor.is_some() {
        return;
    }
    if let Err(e) = st.rooms.read_mail(pen).await {
        tracing::info!(error = %e, "rooms: mail not read");
    }
    settle_pair_races(st, &owner.key_id, pen).await;
}

/// The other's invitation into a room of two is accepted by itself where the
/// rule says so (`rooms::one_chat::may_accept`): both opened a chat at once, or
/// they came back after starting over.
pub(crate) async fn settle_pair_races(st: &ChatState, owner: &str, w: &Writer) {
    st.rooms.settle_pair_races(owner, w).await;
}

pub(crate) async fn room_as_member(st: &ChatState, owner: &Owner, id: &str) -> Result<RoomView, Response> {
    member_of(st, owner, id, false).await
}

/// [`room_as_member`] for a chat read or write (`/v1/chat/{id}/…`): a room
/// held here that the caller is not in answers 403 `chat.not_a_member`
/// (CIRISServer#1072, CSD-091: the app says "you're no longer in this room"
/// instead of retrying a 404 as a seat not confirmed yet).
pub(crate) async fn room_as_chat_member(st: &ChatState, owner: &Owner, id: &str) -> Result<RoomView, Response> {
    member_of(st, owner, id, true).await
}

/// [`room_as_chat_member`] for something new to be written into it. A room nobody
/// moderates any more takes nothing (CC 4.5.13): a chat of two goes on in a new
/// room, begun here and now with an invitation to the other (CIRISServer#1126), a
/// group says why.
async fn room_to_write_in(st: &ChatState, owner: &Owner, pen: &Writer, id: &str) -> Result<RoomView, Response> {
    let room = room_as_chat_member(st, owner, id).await?;
    if !st.rooms.is_locked(&room).await {
        return Ok(room);
    }
    let Some(other) = st.rooms.pair_with(&room.group).await else { return Err(locked(&room)) };
    let ask = crate::connect_requests::Ask {
        owner: owner.key_id.clone(),
        person: other,
        request_id: format!("write-{}", crate::connect_requests::short(&room.group)),
        introduction: Vec::new(),
        pen: Some(pen.clone()),
    };
    let mut joined = crate::connect_requests::start_apart(&st.rooms, ask).await.map_err(answer)?;
    let until = tokio::time::Instant::now() + crate::connect_requests::ROOM_WAIT;
    let old = room.group.as_str();
    let new_room = |p: &crate::connect_requests::Progress| p.rec.stage.over() || p.rec.community_id.as_deref().is_some_and(|c| c != old);
    let p = crate::connect_requests::wait(&mut joined, until, new_room).await;
    if let Some(new) = p.rec.community_id.as_deref().filter(|n| *n != old) {
        if let Some(new) = st.rooms.view(new).await.map_err(answer)? {
            return Ok(new);
        }
    }
    let mut wait = refuse(
        StatusCode::SERVICE_UNAVAILABLE,
        "connect.still_preparing",
        "This chat is still being prepared on this device. Try again in a moment.",
    );
    // The app keeps the message, and sends it again by itself only where it is told
    // when (Client, 2026-12-28).
    wait.headers_mut().insert(axum::http::header::RETRY_AFTER, axum::http::HeaderValue::from(SEATING_RETRY_AFTER_SECS));
    Err(wait)
}

/// 409 `community.locked`: final, there is nothing to wait for.
fn locked(room: &RoomView) -> Response {
    tracing::info!(room = %crate::connect_requests::short(&room.group), "a group without a moderator takes nothing new");
    refuse(
        StatusCode::CONFLICT,
        "community.locked",
        "Nobody can write here right now, because this group has no moderator. You can still read everything.",
    )
}

/// 403 `chat.not_a_member`, in the client's words.
fn not_a_chat_member(id: &str) -> Response {
    crate::auth::refusal::refuse_detail(
        StatusCode::FORBIDDEN,
        "chat.not_a_member",
        "You are not a member of this conversation, so this device can't show it to you.",
        format!("you hold no seated key in room {id:?} on this node"),
    )
}

fn left_room(id: &str) -> Response {
    refuse(StatusCode::NOT_FOUND, "community.left", format!("you left room {id:?}"))
}

/// **The one chat with a person, by any of its rooms' ids** (0.7.8). `Ok(None)`:
/// `id` is no room of two, or no room with that person can be used now.
async fn one_chat_of(st: &ChatState, owner: &Owner, id: &str) -> Result<Option<rooms::Pair>, Response> {
    st.rooms.pair_of(&owner.key_id, id).await.map_err(answer)
}

/// The room to work in for `id`, and every room whose content is shown with it:
/// for a chat with a person all their rooms of two, else the room itself.
async fn chat_and_rooms(st: &ChatState, owner: &Owner, id: &str) -> Result<(RoomView, Vec<RoomView>), Response> {
    let room = room_as_chat_member(st, owner, id).await?;
    let mut all: Vec<RoomView> = match one_chat_of(st, owner, &room.group).await? {
        Some(p) => p.readable().into_iter().cloned().collect(),
        None => Vec::new(),
    };
    if !all.iter().any(|r| r.group == room.group) {
        all.insert(0, room.clone());
    }
    Ok((room, all))
}

/// The room of `id`'s chat that holds the item `row`: every action on a message
/// finds the message's own room, whichever of the chat's ids it came with. The
/// chat's own room when no room holds it (what follows then says so).
pub(crate) async fn room_of_item(st: &ChatState, owner: &Owner, id: &str, row: &ciris_persist::federation::edition2::names::RowId) -> Result<RoomView, Response> {
    let (room, all) = chat_and_rooms(st, owner, id).await?;
    if all.len() > 1 {
        for r in &all {
            let held = match st.rooms.messages(r, &owner.key_id).await {
                Ok(h) => h,
                Err(e) if r.group == room.group => return Err(answer(e)),
                // An older room that does not read keeps nobody from acting in
                // the chat.
                Err(_) => continue,
            };
            if held.iter().any(|m| m.id == *row || m.original == *row) {
                return Ok(r.clone());
            }
        }
    }
    Ok(room)
}

/// Every room of `id`'s chat, the chat itself first.
pub(crate) async fn rooms_of_chat(st: &ChatState, owner: &Owner, id: &str) -> Result<(RoomView, Vec<RoomView>), Response> {
    chat_and_rooms(st, owner, id).await
}

async fn member_of(st: &ChatState, owner: &Owner, id: &str, chat: bool) -> Result<RoomView, Response> {
    // 0.7.8: any id of a chat with a person is that one chat, also the id of a
    // room this person left, while there is another one with them.
    if let Some(p) = one_chat_of(st, owner, id).await? {
        if let Some(room) = p.write_room() {
            st.rooms.names_ready().await;
            return Ok(room.clone());
        }
        if matches!(p.choice, rooms::one_chat::Choice::Chat { .. }) {
            // Another device of this person sits in it with them; the rows are
            // on their way here.
            return Err(seating(id));
        }
    }
    // A room left on this device answers so at once, before any read of the
    // room, and whether or not its resignation is signed yet
    // (CIRISServer#1071).
    if st.rooms.left_here(id, &owner.key_id).await {
        return Err(left_room(id));
    }
    // The kept display names are in memory before any row of the room is
    // named (0.6.7).
    st.rooms.names_ready().await;
    let nf = || {
        refuse(
            StatusCode::NOT_FOUND,
            "community.not_found",
            format!("no room {id:?} that you are a member of on this node"),
        )
    };
    let Some(room) = st.rooms.view(id).await.map_err(answer)? else {
        return Err(if st.rooms.seating(id, &owner.key_id).await.map_err(answer)? { seating(id) } else { nf() });
    };
    let me = st.rooms.speaker(&room, &owner.key_id).await.map_err(answer)?;
    if me.is_some_and(|k| room.roster.contains(&k)) {
        Ok(room)
    } else if st.rooms.seating(id, &owner.key_id).await.map_err(answer)? {
        Err(seating(id))
    } else {
        // A person who left, or was removed, is told so: the same 404, its
        // own reason, and final (client dial 12-12: a bare not_found is what
        // 0.6.6 answered while a seat was confirmed, so a client retried it).
        Err(match st.rooms.ended_how(id, &owner.key_id).await {
            Some("left") => left_room(id),
            Some(_) => refuse(StatusCode::NOT_FOUND, "community.removed", format!("you were removed from room {id:?}")),
            // The room is held here and the caller is not in it.
            None if chat => not_a_chat_member(id),
            None => nf(),
        })
    }
}

/// How long a client waits before asking again while a seat is confirmed.
const SEATING_RETRY_AFTER_SECS: u64 = 2;

/// 409 `community.seating` with `Retry-After` (CIRISServer#960): the person
/// accepted the invitation and the room has not seated their key yet. The
/// same call succeeds once it has, so a client holds the act and asks again;
/// a 404 here told it the room was gone and it dropped the message.
fn seating(id: &str) -> Response {
    tracing::info!(room = %id, retry_after_secs = SEATING_RETRY_AFTER_SECS, "chat: the room is still seating this person; the caller is told to ask again");
    let mut r = refuse(
        StatusCode::CONFLICT,
        "community.seating",
        "You're still being added to this room. Try again in a moment.",
    );
    r.headers_mut().insert(
        axum::http::header::RETRY_AFTER,
        axum::http::HeaderValue::from(SEATING_RETRY_AFTER_SECS),
    );
    r
}

fn rfc3339(ms: u64) -> String {
    chrono::DateTime::from_timestamp_millis(i64::try_from(ms).unwrap_or(0))
        .unwrap_or_default()
        .to_rfc3339()
}

/// The one name to show for a room to `owner` (0.6.7): the owner's own
/// label for it; else, for a two-person chat, the name of the person it is
/// with; else the name its founding states; `None` when none of those.
pub(crate) async fn room_display_name(st: &ChatState, room: &RoomView, owner: &Owner) -> Option<String> {
    let other = st.rooms.pair_with(&room.group).await;
    room_display_name_of(st, room, owner, other.as_deref()).await
}

/// [`room_display_name`] where the caller knows whom the room is a chat with.
async fn room_display_name_of(st: &ChatState, room: &RoomView, owner: &Owner, pair_with: Option<&str>) -> Option<String> {
    st.rooms.names_ready().await;
    if let Some(l) = st.rooms.room_label(&owner.key_id, &room.group) {
        return Some(l);
    }
    if let Some(other) = pair_with {
        // A two-person chat's founding name is not a name anyone chose.
        return st.rooms.display_name(&owner.key_id, other);
    }
    room.name.as_deref().map(str::trim).filter(|n| !n.is_empty()).map(str::to_owned)
}

async fn room_json(st: &ChatState, room: &RoomView, owner: &Owner) -> serde_json::Value {
    let me = st
        .rooms
        .speaker(room, &owner.key_id)
        .await
        .ok()
        .flatten();
    room_json_as(st, room, owner, me).await
}

/// [`room_json`] where the caller knows the key that speaks for the owner.
async fn room_json_as(st: &ChatState, room: &RoomView, owner: &Owner, me: Option<String>) -> serde_json::Value {
    let role_of = |k: &str| {
        if room.founders.iter().any(|f| f == k) {
            "founder"
        } else {
            "member"
        }
    };
    let mut roles: std::collections::BTreeMap<&str, Vec<&str>> = std::collections::BTreeMap::new();
    for k in &room.roster {
        roles.entry(role_of(k)).or_default().push(k);
    }
    let pair = st.rooms.pair_of(&owner.key_id, &room.group).await.ok().flatten();
    let pair_with = pair.as_ref().map(|p| p.other.clone());
    let display_name = room_display_name_of(st, room, owner, pair_with.as_deref()).await;
    // One chat may lie in several rooms of two: the newest of them all.
    let mut lies_in: Vec<&str> = vec![room.group.as_str()];
    lies_in.extend(pair.iter().flat_map(|p| &p.rooms).map(|r| r.facts.id.as_str()).filter(|id| *id != room.group));
    let last_message_at = st.rooms.last_message_at(&lies_in).await.map(rfc3339);
    // A chat of two is never locked for its reader: it goes on in a new room.
    let group = pair.is_none() && room.name.as_deref() != Some(SELF_ROOM_NAME);
    let duties = if group { st.rooms.duties_now(room).await } else { room.duty_holders.clone() };
    let locked = group && st.rooms.is_locked(room).await;
    serde_json::json!({
        "community_id": room.group,
        // When the last message or file came in, for a list with the newest
        // chat first (CIRISServer#1028). Null: none yet.
        "last_message_at": last_message_at,
        "name": room.name,
        // The name to show (0.6.7): the reader's own label for the room,
        // else the other person's name in a two-person chat, else `name`.
        // `label` is the reader's own label alone (null when unset).
        "display_name": display_name,
        "label": st.rooms.room_label(&owner.key_id, &room.group),
        "kind": "room",
        // A two-person chat: the contact it is with (its roster is fixed).
        "is_pair_room": pair_with.is_some(),
        "chat_with": pair_with,
        // 0.7.8: the ids of every room of two with that person; each of them
        // answers as this one chat. `state`: `chat` (both are in it) or
        // `waiting_for_them`. Null for any other room.
        "chat_ids": pair.as_ref().map(|p| p.rooms.iter().map(|r| r.facts.id.clone()).collect::<Vec<_>>()),
        "state": pair.as_ref().map(|p| if p.usable() { "chat" } else { "waiting_for_them" }),
        // 0.7.7: a chat begun on this device that nobody ever came to, and no
        // request works on: the app offers to go on or to leave. The node
        // never removes it.
        "unfinished_chat": st.rooms.unfinished_chat(room, &owner.key_id).await,
        // 0.7.9: the person's own notes room (`GET /v1/notes`), which the app
        // does not list as a group.
        "is_notes_room": is_self_room(room),
        "tier": "community",
        "cohort_scope": "community",
        "private": room.private,
        "consensus_protocol": room.consensus_protocol,
        "founded_at": rfc3339(room.founded_at_ms),
        "member_count": room.roster.len(),
        "max_people": serde_json::Value::Null,
        "my_key_id": me,
        "my_role": me.as_deref().map(role_of),
        // `key_id` is the member's key in this room (a room key in a private
        // room). `person` is the person behind it, present only when known
        // on this node (a public room's key is the person; the reader's own;
        // a room key whose binding this node opened). `is_me`: the reader.
        "members": room.roster.iter().map(|k| {
            let is_me = me.as_deref() == Some(k.as_str());
            let person = if !room.private {
                Some(k.clone())
            } else if is_me {
                Some(owner.key_id.clone())
            } else {
                st.rooms.person_behind(&room.group, k)
            };
            let mut m = serde_json::json!({
                "key_id": k,
                "role": role_of(k),
                "joined_at": serde_json::Value::Null,
                "is_me": is_me,
            });
            if let (Some(p), Some(o)) = (person, m.as_object_mut()) {
                // The name to show for the person (0.6.7), null when none.
                o.insert("display_name".into(), serde_json::json!(st.rooms.display_name(&owner.key_id, &p)));
                o.insert("person".into(), serde_json::json!(p));
            }
            m
        }).collect::<Vec<_>>(),
        "roles": roles,
        // Who holds a duty now, and not who the founding names.
        "duty_holders": duties,
        // Nobody moderates it: it is read only until somebody does (CC 4.5.13).
        "locked": locked,
        // How many members must sign to remove one member, asked of the
        // kernel's own count (never re-derived here); null when no removal
        // can conclude (fewer than two other members).
        "removal": serde_json::json!({
            "voices_needed": removal_voices_needed(room.roster.len()),
            "floor": ciris_persist::present::k5::seat::COMMUNITY_FLOOR,
            "counted_over": room.roster.len().saturating_sub(1),
        }),
        "call": call_of_chat(st, room, pair.as_ref()).await,
    })
}

/// The live call of a chat: of its room, else of another room of two with that
/// person (a call can ring out of an older one).
async fn call_of_chat(st: &ChatState, room: &RoomView, pair: Option<&rooms::Pair>) -> serde_json::Value {
    let calls = st.rooms.calls();
    let own = calls.call_summary(room).await;
    if !own.is_null() {
        return own;
    }
    for r in pair.map(rooms::Pair::readable).unwrap_or_default() {
        if r.group != room.group {
            let c = calls.call_summary(r).await;
            if !c.is_null() {
                return c;
            }
        }
    }
    serde_json::Value::Null
}

/// The fewest voices (members other than the one removed) that conclude a
/// removal from a majority room of `n` members, by the kernel's community
/// floor and group count; `None` when none can.
#[must_use]
pub fn removal_voices_needed(n: usize) -> Option<usize> {
    use ciris_persist::present::k5::seat::{group_count, removal_floor_met, GroupCount, Policy, COMMUNITY_FLOOR};
    if n < 2 {
        return None;
    }
    let removed = [0usize];
    let members: std::collections::BTreeSet<usize> = (1..n).collect();
    for v in 1..n {
        let voices: std::collections::BTreeSet<usize> = (1..=v).collect();
        let c = GroupCount {
            policy: Some(Policy::Strict(1, 2)),
            offer: false,
            to: &removed,
            members: &members,
            voices: &voices,
            need: None,
        };
        if removal_floor_met(&c, COMMUNITY_FLOOR) && group_count(&c, |_| 1) == Some(true) {
            return Some(v);
        }
    }
    None
}

// ─── Rooms ──────────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct CreateRequest {
    name: String,
    #[serde(default)]
    members: Vec<String>,
    #[serde(default)]
    tier: Option<String>,
    #[serde(default)]
    private: Option<bool>,
    /// 0.6 founds every room under majority; any other word is refused, not
    /// silently replaced.
    #[serde(default)]
    consensus_protocol: Option<String>,
}

async fn create_community(State(st): State<ChatState>, headers: HeaderMap, body: axum::body::Bytes) -> Response {
    let (owner, pen) = match writer(&st, &headers).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let req: CreateRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return malformed(format!("expected {{\"name\": \"…\", \"private\"?: bool}}: {e}")),
    };
    let name = req.name.trim().to_owned();
    if name.is_empty() || name.chars().count() > MAX_NAME_CHARS {
        return refuse(
            StatusCode::BAD_REQUEST,
            "community.name_empty",
            format!("a room needs a name of 1 to {MAX_NAME_CHARS} characters"),
        );
    }
    if let Some(p) = req.consensus_protocol.as_deref().map(str::trim) {
        if p != crate::rooms::CONSENSUS {
            return refuse(
                StatusCode::BAD_REQUEST,
                "community.consensus_protocol_unsupported",
                format!("0.6 founds rooms under \"{}\" only; {p:?} is not offered", crate::rooms::CONSENSUS),
            );
        }
    }
    if req.tier.as_deref().is_some_and(|t| t != "community") {
        return refuse(
            StatusCode::BAD_REQUEST,
            "community.tier_unknown",
            "Only community rooms can be created.",
        );
    }
    if req.members.iter().any(|m| *m != owner.key_id) {
        return crate::membership_invites::founding_member_unsigned(
            "nobody joins a room without their own acceptance: found it, then invite".into(),
        );
    }
    if name_is_reserved(&name) {
        return refuse(StatusCode::BAD_REQUEST, "community.name_reserved", "That name is kept for your own notes. Choose another name.");
    }
    match st.rooms.found(&pen, &name, req.private.unwrap_or(true)).await {
        Ok(room) => (StatusCode::CREATED, Json(room_json(&st, &room, &owner).await)).into_response(),
        Err(r) => answer(r),
    }
}

async fn list_communities(State(st): State<ChatState>, headers: HeaderMap) -> Response {
    let owner = match reader(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    read_mail_unless_busy(&st, &headers, &owner).await;
    // An app that waits long for the list asks again meanwhile: all who ask
    // now are answered by one reading (0.7.7; a phone had 31 of them open).
    st.list_once(&owner, "communities", "", |st, owner| async move { communities(&st, &owner).await }).await
}

async fn communities(st: &ChatState, owner: &Owner) -> Response {
    // Asked before the rooms are read as well: a chat that comes in between is
    // neither in this answer nor on its way any more.
    let before = catching_up_json(st, owner, crate::rooms::Listed::Rooms(&Default::default())).await;
    let rooms = match st.rooms.seated_rooms(&owner.key_id).await {
        Ok(r) => r,
        Err(r) => return answer(r),
    };
    let sits_in: std::collections::BTreeSet<String> = rooms.iter().map(|r| r.0.group.clone()).collect();
    // 0.7.8: one row per person. Which room it is, is read from the rows now,
    // never remembered (`rooms::one_chat`).
    let pairs = match st.rooms.pairs(&owner.key_id).await {
        Ok(p) => p,
        Err(r) => return answer(r),
    };
    let shown: std::collections::HashMap<String, Option<String>> = pairs
        .iter()
        .flat_map(|p| {
            let row = p.write_room().map(|r| r.group.clone());
            p.rooms.iter().map(move |r| (r.facts.id.clone(), row.clone()))
        })
        .collect();
    let mut out = Vec::new();
    let mut folded = 0usize;
    for (r, me) in rooms {
        if shown.get(&r.group).is_some_and(|row| row.as_deref() != Some(r.group.as_str())) {
            folded += 1;
            continue;
        }
        out.push(room_json_as(st, &r, owner, Some(me)).await);
    }
    let total = out.len();
    if folded > 0 {
        tracing::debug!(rows = total, folded, "one chat: rooms of two with a person who has another one are shown under the one chat");
    }
    let mut v = serde_json::json!({ "communities": out, "total": total, "resume": null });
    let now = catching_up_json(st, owner, crate::rooms::Listed::Rooms(&sits_in)).await.or(before.filter(|_| total == 0));
    if let (Some(c), Some(o)) = (now, v.as_object_mut()) {
        o.insert("catching_up".into(), c);
    }
    Json(v).into_response()
}

/// `catching_up`: this device joined the person's others a moment ago and is
/// getting their chats. `still_receiving`: rows came within the last seconds.
/// `reachable`: a link to another device of the person stands now. `None` when
/// it is not catching up. No time is promised: none is known.
pub(crate) async fn catching_up_json(
    st: &ChatState,
    owner: &Owner,
    shown: crate::rooms::Listed<'_>,
) -> Option<serde_json::Value> {
    let c = st.rooms.list_catching_up(&owner.key_id, shown).await?;
    Some(catching_up_of(st, owner, c).await)
}

async fn catching_up_of(st: &ChatState, owner: &Owner, (since, receiving): (u64, bool)) -> serde_json::Value {
    serde_json::json!({
        "from": "other_device",
        "since": rfc3339(since),
        "still_receiving": receiving,
        "reachable": st.rooms.own_device_in_reach(&owner.key_id).await,
    })
}

async fn read_community(State(st): State<ChatState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let owner = match reader(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    read_mail_unless_busy(&st, &headers, &owner).await;
    match room_as_member(&st, &owner, &id).await {
        Ok(room) => Json(room_json(&st, &room, &owner).await).into_response(),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
struct InviteRequest {
    key_id: String,
    #[serde(default)]
    role: Option<String>,
    /// Signed rows that introduce the invitee's devices (hex statements:
    /// the invitee's `GET /v1/self/device-rows`), put through this node's
    /// door before the invitee's device occurrences are read. NEW in 0.6
    /// rev 9 (replaces `binding_key`).
    #[serde(default)]
    introduction: Vec<String>,
}

pub(crate) fn introduction_of(rows: &[String]) -> Result<Vec<Vec<u8>>, Response> {
    rows.iter()
        .map(|k| hex::decode(k.trim()).map_err(|e| malformed(format!("introduction rows are hex: {e}"))))
        .collect()
}

async fn invite(
    State(st): State<ChatState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    let (owner, pen) = match writer(&st, &headers).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let req: InviteRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return malformed(format!("expected {{\"key_id\": \"…\"}}: {e}")),
    };
    let room = match room_as_member(&st, &owner, &id).await {
        Ok(r) => r,
        Err(r) => return r,
    };
    // A two-person chat's roster is the pair: it is never widened (a third
    // person would read the chat). Talk with more people in a new room.
    if st.rooms.pair_with(&room.group).await.is_some() {
        return refuse(
            StatusCode::CONFLICT,
            "community.pair_room_fixed",
            format!(
                "{:?} is a two-person chat; its roster is the pair and cannot change. Open a room (POST /v1/communities) to talk with more people",
                room.group
            ),
        );
    }
    // A self room holds the person's notes and files: nobody is invited in.
    if room.name.as_deref() == Some(SELF_ROOM_NAME) {
        return refuse(StatusCode::CONFLICT, "community.self_room_private", "Your notes and files stay yours: nobody can be invited to them.");
    }
    if st.rooms.is_locked(&room).await {
        return refuse(StatusCode::CONFLICT, "community.locked_no_invitations", "Nobody can be invited right now, because this group has no moderator.");
    }
    // CIRISServer#1072 (CSD-103, CSD-106 R3): the two refusals the app's
    // cards key on. Someone already in the room is not invited again; a
    // person is added only from the adder's contacts (CC 2.6.8: a contact is
    // the person's owner binding addressed to them). A contact list that
    // cannot be read refuses nothing.
    let invitee = req.key_id.trim();
    if st.rooms.person_in_room(&room, invitee).await {
        return crate::auth::refusal::refuse_detail(
            StatusCode::CONFLICT,
            "community.already_member",
            "That person is already in this room.",
            format!("{invitee} is already a member of {:?}", room.group),
        );
    }
    if st.rooms.is_contact(&owner.key_id, invitee).await == Some(false) {
        return crate::auth::refusal::refuse_detail(
            StatusCode::FORBIDDEN,
            "community.not_a_contact",
            "That person is not a contact yet. Add them as a contact first.",
            format!("{invitee} is not one of your contacts"),
        );
    }
    let intro = match introduction_of(&req.introduction) {
        Ok(k) => k,
        Err(r) => return r,
    };
    match st.rooms.invite(&room, &pen, invitee, &intro).await {
        Ok(envelope) => (
            StatusCode::ACCEPTED,
            Json(serde_json::json!({
                "state": "invited",
                "proposal_id": envelope,
                "group_kind": "community",
                "group_id": room.group,
                "invitee_key_id": req.key_id.trim(),
                "role": req.role,
                "expires_at": rfc3339(now_ms() + u64::from(rooms::INVITE_TTL_S) * 1000),
            })),
        )
            .into_response(),
        Err(r) => answer(r),
    }
}

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0)
}

async fn list_invites(State(st): State<ChatState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let owner = match reader(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    read_mail_unless_busy(&st, &headers, &owner).await;
    let room = match room_as_member(&st, &owner, &id).await {
        Ok(r) => r,
        Err(r) => return r,
    };
    // 0.7.9: the ones this device sent. No `viewer_key_id`: the app offers
    // "take back" by it, and a sent invitation can't be taken back yet.
    match st.rooms.sent_invitations(&room, &owner.key_id).await {
        Ok(sent) => {
            let invites: Vec<serde_json::Value> = sent
                .into_iter()
                .map(|(i, state)| {
                    serde_json::json!({
                        "proposal_id": i.proposal,
                        "invitee_key_id": i.invitee,
                        "role": serde_json::Value::Null,
                        "proposer_key_id": i.by,
                        "proposed_at": rfc3339(i.sent_ms),
                        "expires_at": rfc3339(i.expires_ms),
                        "state": state,
                        // 0.7.10: they had said yes, and it can't be used any
                        // more. They have to be invited again.
                        "accepted_lapsed": i.accepted_lapsed(state),
                    })
                })
                .collect();
            Json(serde_json::json!({ "community_id": id, "invites": invites })).into_response()
        }
        Err(r) => answer(r),
    }
}

async fn remove_member(
    State(st): State<ChatState>,
    headers: HeaderMap,
    Path((id, key_id)): Path<(String, String)>,
) -> Response {
    let owner = match author(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    // A removal that names the caller's own key (or the caller) is leaving,
    // and leaving waits on no pen and no state of the room (CIRISServer#1071).
    if key_id == owner.key_id || st.rooms.own_key_in(&id, &owner.key_id).await.as_deref() == Some(key_id.as_str()) {
        return leave_as(&st, &headers, &owner, &id).await;
    }
    let pen = match chat_pen_of(&st, &headers, &owner).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let room = match room_as_member(&st, &owner, &id).await {
        Ok(r) => r,
        Err(r) => return r,
    };
    match st.rooms.remove(&room, &pen, &key_id).await {
        Ok(row) => Json(serde_json::json!({
            "community_id": id,
            "op": "remove",
            "key_id": key_id,
            "attestation_id": rooms::hex_of(&row),
        }))
        .into_response(),
        Err(r) => answer(r),
    }
}

/// LEAVE (CIRISServer#1071): never refused for the room's state or the
/// person's key. The room is gone on this device at once; the resignation is
/// signed now, or owed and signed when it can be (`RoomsHost::leave_room`).
/// 200 `{community_id, op: "leave", state, attestation_id, everywhere,
/// message}`: `state` is `left` (resigned; also a repeated leave),
/// `left_here` (the resignation is owed), `declined` or `invitation_dropped`
/// (a room only invited to), `own_notes` (the person's own notes room: nothing
/// changes). 404 `community.not_found` only when nothing of
/// the room is held here for the caller.
async fn leave_as(st: &ChatState, headers: &HeaderMap, owner: &Owner, id: &str) -> Response {
    // 0.7.8: a chat with a person is left as one: every room of two with them,
    // or an older one would be the chat again a moment later.
    let mut others: Vec<String> = Vec::new();
    let mut id = id.to_owned();
    if let Ok(Some(p)) = st.rooms.pair_of(&owner.key_id, &id).await {
        for r in &p.rooms {
            let in_it = r.facts.mine || r.facts.own_device_says_both || st.rooms.seating(&r.facts.id, &owner.key_id).await.unwrap_or(false);
            if in_it && r.facts.id != id {
                others.push(r.facts.id.clone());
            }
        }
        // Asked by the id of a room left before: the chat they are in now.
        if st.rooms.left_here(&id, &owner.key_id).await {
            if let Some(now) = p.id().filter(|_| !others.is_empty()) {
                id = now.to_owned();
                others.retain(|o| *o != id);
            }
        }
    }
    for o in &others {
        let pen = if st.rooms.holds_room_key(o, &owner.key_id).await { None } else { chat_pen_of(st, headers, owner).await.ok() };
        if let Some(l) = st.rooms.leave_room(o, &owner.key_id, pen.as_ref()).await {
            tracing::info!(room = %o, state = l.state, everywhere = l.everywhere, detail = %l.detail, "chat: left another room of two with the same person");
        }
    }
    let id = id.as_str();
    // The person's own notes room (a room of one the node founded for their
    // notes and files): there is nobody to leave, and hiding a person's notes
    // because a client sent a leave is a loss they did not ask for (the lead's
    // ruling, 2026-12-22). The leave answers success and changes nothing,
    // `state: "own_notes"`; deleting notes has its own routes.
    if let Ok(Some(room)) = st.rooms.view(id).await {
        let mine = st.rooms.speaker(&room, &owner.key_id).await.ok().flatten().is_some_and(|k| room.roster.contains(&k));
        if mine && is_self_room(&room) {
            tracing::info!(room = %id, "chat: a leave of the person's own notes room changes nothing");
            return Json(serde_json::json!({
                "community_id": id,
                "op": "leave",
                "state": "own_notes",
                "attestation_id": serde_json::Value::Null,
                "everywhere": true,
                "message": "This is your own notes room. There is nobody to leave, so nothing changed.",
                "waiting_on": serde_json::Value::Null,
            }))
            .into_response();
        }
    }
    // A private room's resignation is signed by the person's room key, which
    // this node holds: the person's own key is opened only where it signs (a
    // public room, an invitation's decline), and a key that does not open
    // only delays the resignation.
    let pen = if st.rooms.holds_room_key(id, &owner.key_id).await {
        None
    } else {
        chat_pen_of(st, headers, owner).await.ok()
    };
    let Some(l) = st.rooms.leave_room(id, &owner.key_id, pen.as_ref()).await else {
        return refuse(
            StatusCode::NOT_FOUND,
            "community.not_found",
            format!("no room {id:?} that you are a member of on this node"),
        );
    };
    let message = if l.everywhere {
        "You left this room."
    } else {
        "You left this room on this device. The others will see it when this device can reach the room."
    };
    tracing::info!(room = %id, state = l.state, everywhere = l.everywhere, detail = %l.detail, "chat: left a room");
    Json(serde_json::json!({
        "community_id": id,
        "op": "leave",
        "state": l.state,
        "attestation_id": l.row.as_ref().map(rooms::hex_of),
        "everywhere": l.everywhere,
        "message": message,
        "waiting_on": (!l.everywhere).then_some(l.detail),
    }))
    .into_response()
}

async fn leave_community(State(st): State<ChatState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let owner = match author(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    leave_as(&st, &headers, &owner, &id).await
}

/// `GET /v1/communities/{id}/moderators`: who moderates the group, what is
/// offered, and whether it is locked once the reader leaves (CIRISServer#1111).
/// The app says so before a last moderator goes, and offers to name another; it
/// never keeps anybody from leaving (CC 4.5.13).
async fn read_moderators(State(st): State<ChatState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let owner = match reader(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let room = match room_as_member(&st, &owner, &id).await {
        Ok(r) => r,
        Err(r) => return r,
    };
    let me = match st.rooms.speaker(&room, &owner.key_id).await {
        Ok(m) => m,
        Err(r) => return answer(r),
    };
    // Not read now: the app asks again, and nobody is asked for what may not be owed.
    let owed = match &me {
        Some(k) => st.rooms.statement_owed(&room, k).await.ok().flatten(),
        None => None,
    };
    let recalls = match st.rooms.recalls(&room, me.as_deref().unwrap_or_default()).await {
        Ok(r) => r,
        Err(r) => return answer(r),
    };
    match st.rooms.moderators(&room).await {
        Ok(m) => {
            let mine = |k: &String| Some(k) == me.as_ref();
            Json(serde_json::json!({
                "community_id": room.group,
                "moderators": m.now,
                "i_moderate": m.now.iter().any(mine),
                "statement_owed": owed.as_ref().map(rooms::hex_of),
                "locked": m.locked,
                "locks_when_i_leave": m.now.len() == 1 && m.now.iter().any(mine) && room.roster.len() > 1,
                "offers": m.offers.iter().map(|o| serde_json::json!({
                    "attestation_id": rooms::hex_of(&o.row),
                    "key_id": o.to,
                    "to_me": mine(&o.to),
                    "offered_by": o.by,
                    "accepted": o.accepted,
                })).collect::<Vec<_>>(),
                // Moderators whom some members want to take the duty from.
                "recalls": recalls,
            }))
            .into_response()
        }
        Err(r) => answer(r),
    }
}

/// `POST /v1/communities/{id}/moderators` `{"key_id": …}`: a moderator asks a
/// member (their key in the group) to moderate it, too. Theirs once they accept.
async fn offer_moderating(State(st): State<ChatState>, headers: HeaderMap, Path(id): Path<String>, body: axum::body::Bytes) -> Response {
    #[derive(Deserialize)]
    struct Offer {
        key_id: String,
    }
    let (owner, pen) = match writer(&st, &headers).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let req: Offer = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return malformed(format!("expected {{\"key_id\": \"…\"}}: {e}")),
    };
    let room = match room_as_member(&st, &owner, &id).await {
        Ok(r) => r,
        Err(r) => return r,
    };
    if st.rooms.pair_with(&room.group).await.is_some() {
        return refuse(StatusCode::CONFLICT, "community.no_moderators_in_a_chat", "A chat of two needs no second moderator.");
    }
    match st.rooms.offer_duty(&room, &pen, req.key_id.trim()).await {
        Ok(row) => Json(serde_json::json!({ "community_id": room.group, "attestation_id": rooms::hex_of(&row), "key_id": req.key_id.trim() })).into_response(),
        Err(r) => answer(r),
    }
}

/// `POST /v1/communities/{id}/moderators/{attestation_id}/accept`: the reader
/// accepts. `{"adult": true}`: they said on the screen that they are an adult, and the
/// acceptance states it (CIRISServer#1184); without it they are asked later
/// (`statement_owed`). `i_moderate` is false while more moderators have to agree.
async fn accept_moderating(State(st): State<ChatState>, headers: HeaderMap, Path((id, row)): Path<(String, String)>, body: axum::body::Bytes) -> Response {
    #[derive(Deserialize, Default)]
    struct Accept {
        adult: Option<bool>,
    }
    let said: Accept = if body.is_empty() {
        Accept::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(a) => a,
            Err(e) => return refuse(StatusCode::BAD_REQUEST, "community.malformed", e.to_string()),
        }
    };
    if said.adult == Some(false) {
        return answer(rooms::moderators::not_an_adult());
    }
    let (owner, pen) = match writer(&st, &headers).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let room = match room_as_member(&st, &owner, &id).await {
        Ok(r) => r,
        Err(r) => return r,
    };
    let Some(rid) = rooms::row_of_hex(&row) else {
        return refuse(StatusCode::NOT_FOUND, "community.no_such_offer", "That offer isn't there any more.");
    };
    match st.rooms.accept_duty(&room, &pen, &rid, said.adult == Some(true)).await {
        Ok(now) => Json(serde_json::json!({ "community_id": room.group, "attestation_id": row, "i_moderate": now })).into_response(),
        Err(r) => answer(r),
    }
}

/// The room `id` with the member who acts in it, a group and no chat of two.
async fn group_to_act_in(st: &ChatState, headers: &HeaderMap, id: &str) -> Result<(Owner, Writer, RoomView), Response> {
    let (owner, pen) = writer(st, headers).await?;
    let room = room_as_member(st, &owner, id).await?;
    if st.rooms.pair_with(&room.group).await.is_some() {
        return Err(refuse(StatusCode::CONFLICT, "community.no_moderators_in_a_chat", "A chat of two needs no second moderator."));
    }
    Ok((owner, pen, room))
}

/// How the vote stands, after an act in it too.
async fn the_vote(st: &ChatState, owner: &Owner, room: &RoomView) -> Response {
    match st.rooms.election(room, &owner.key_id).await {
        Ok(e) => Json(serde_json::json!({ "community_id": room.group, "election": e })).into_response(),
        Err(r) => answer(r),
    }
}

/// `GET /v1/communities/{id}/election`: the vote of a group without a moderator
/// (`crate::rooms::election`). `election` is null while it has one.
async fn read_election(State(st): State<ChatState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let owner = match reader(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    match room_as_member(&st, &owner, &id).await {
        Ok(room) => the_vote(&st, &owner, &room).await,
        Err(r) => r,
    }
}

/// `POST /v1/communities/{id}/election/vote` `{"ranks": ["<key>", …]}`: up to three
/// members, best first. Again takes the earlier vote back.
async fn vote_for_moderator(State(st): State<ChatState>, headers: HeaderMap, Path(id): Path<String>, body: axum::body::Bytes) -> Response {
    #[derive(Deserialize)]
    struct Vote {
        ranks: Vec<String>,
    }
    let vote: Vote = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => return malformed(format!("expected {{\"ranks\": [\"…\"]}}: {e}")),
    };
    let (owner, pen, room) = match group_to_act_in(&st, &headers, &id).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    match st.rooms.vote_for_moderator(&room, &pen, &vote.ranks).await {
        Ok(_) => the_vote(&st, &owner, &room).await,
        Err(r) => answer(r),
    }
}

/// `POST /v1/communities/{id}/election/decline`: the caller doesn't want to moderate.
async fn decline_moderating(State(st): State<ChatState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let (owner, pen, room) = match group_to_act_in(&st, &headers, &id).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    match st.rooms.decline_moderating(&room, &pen).await {
        Ok(()) => the_vote(&st, &owner, &room).await,
        Err(r) => answer(r),
    }
}

/// `POST /v1/communities/{id}/election/accept` `{"adult": true}`: the one who won takes
/// the duty. They say on the screen that they are an adult, as with an offer.
async fn accept_election(State(st): State<ChatState>, headers: HeaderMap, Path(id): Path<String>, body: axum::body::Bytes) -> Response {
    #[derive(Deserialize)]
    struct Accept {
        adult: bool,
    }
    let said: Accept = match serde_json::from_slice(&body) {
        Ok(a) => a,
        Err(e) => return malformed(format!("expected {{\"adult\": true}}: {e}")),
    };
    if !said.adult {
        return answer(rooms::moderators::not_an_adult());
    }
    let (_, pen, room) = match group_to_act_in(&st, &headers, &id).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    match st.rooms.accept_election(&room, &pen).await {
        Ok(now) => Json(serde_json::json!({ "community_id": room.group, "i_moderate": now })).into_response(),
        Err(r) => answer(r),
    }
}

/// What becomes of what a moderator withheld when their duty ends.
#[derive(Deserialize)]
struct EndOfDuty {
    /// It stays withheld. Without a word it does.
    #[serde(default = "kept")]
    keep_what_they_did: bool,
}

fn kept() -> bool {
    true
}

fn end_of_duty(body: &[u8]) -> Result<EndOfDuty, Response> {
    if body.is_empty() {
        return Ok(EndOfDuty { keep_what_they_did: true });
    }
    serde_json::from_slice(body).map_err(|e| malformed(format!("expected {{\"keep_what_they_did\"?: bool}}: {e}")))
}

/// `POST /v1/communities/{id}/moderators/lay-down`: the caller moderates no longer, and
/// stays a member. Where they were the last, the group is locked and chooses
/// (`locks_when_i_leave` says it beforehand).
async fn lay_down(State(st): State<ChatState>, headers: HeaderMap, Path(id): Path<String>, body: axum::body::Bytes) -> Response {
    let end = match end_of_duty(&body) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let (_, pen, room) = match group_to_act_in(&st, &headers, &id).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    match st.rooms.lay_duty_down(&room, &pen, end.keep_what_they_did).await {
        Ok(()) => Json(serde_json::json!({ "community_id": room.group, "i_moderate": false })).into_response(),
        Err(r) => answer(r),
    }
}

/// `POST /v1/communities/{id}/moderators/{key_id}/recall`: the caller wants to take the
/// duty from a moderator, or agrees with the members who do. `done`: enough agreed.
async fn recall(State(st): State<ChatState>, headers: HeaderMap, Path((id, holder)): Path<(String, String)>, body: axum::body::Bytes) -> Response {
    let end = match end_of_duty(&body) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let (_, pen, room) = match group_to_act_in(&st, &headers, &id).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    match st.rooms.recall(&room, &pen, &holder, end.keep_what_they_did).await {
        Ok(done) => Json(serde_json::json!({ "community_id": room.group, "key_id": holder, "done": done })).into_response(),
        Err(r) => answer(r),
    }
}

/// A public room's open door: the caller asks a founder's node to seat them
/// (the same answer envelope an accepted invitation sends).
async fn join_community(
    State(st): State<ChatState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    let (_owner, pen) = match writer(&st, &headers).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let _ = body;
    let room = match st.rooms.view(&id).await {
        Ok(Some(r)) => r,
        Ok(None) => {
            return refuse(
                StatusCode::NOT_FOUND,
                "community.not_found",
                format!("no founding of {id:?} is held on this node"),
            )
        }
        Err(r) => return answer(r),
    };
    if room.private {
        return refuse(
            StatusCode::FORBIDDEN,
            "community.private_room",
            "This is a private room. You join it when a member invites you and you accept.",
        );
    }
    match st.rooms.join_public(&room, &pen).await {
        Ok(env) => (
            StatusCode::ACCEPTED,
            Json(serde_json::json!({"state": "asked", "community_id": id, "request_id": env})),
        )
            .into_response(),
        Err(r) => answer(r),
    }
}

#[derive(Deserialize)]
struct StartChatRequest {
    key_id: String,
    /// As [`InviteRequest::introduction`].
    #[serde(default)]
    introduction: Vec<String>,
    /// Answer what this open WOULD do, writing nothing (the client's
    /// confirm sheet: the preview is the execution's own decision).
    #[serde(default)]
    dry_run: bool,
    /// 0.7.8, `false`: find the chat with this person, never begin one
    /// ([`find_chat`]): nothing is read from the mail, signed, sent or kept.
    /// `true`: the person was asked and wants a new one. Absent: an app from
    /// before 0.7.8.
    #[serde(default)]
    create: Option<bool>,
    /// 0.7.7: the caller follows the request
    /// (`GET /v1/contacts/connect-requests`): answered as soon as the room is
    /// there, with `request`; 202 with `community_id: null` when it is not
    /// there in time. Without it the answers are those of 0.7.6.
    #[serde(default)]
    connect_request: bool,
}

/// `POST /v1/chat`: a two-person private room, founded here, the other
/// person invited (they join by accepting).
///
/// The work is a connect request (`connect_requests`, 0.7.7): this call starts
/// it, or joins the open one, and then only watches it. A caller who goes away
/// ends nothing, and one who comes back finds the same room and the same
/// invitation. Until 0.7.6 the work was the call's own and ended with it.
async fn start_chat(State(st): State<ChatState>, headers: HeaderMap, body: axum::body::Bytes) -> Response {
    let began = tokio::time::Instant::now();
    if let Ok(q) = serde_json::from_slice::<StartChatRequest>(&body) {
        if q.create == Some(false) {
            let owner = match reader(&st, &headers).await {
                Ok(o) => o,
                Err(r) => return r,
            };
            return find_chat(&st, &owner, q.key_id.trim()).await;
        }
    }
    let (owner, pen) = match writer(&st, &headers).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let req: StartChatRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return malformed(format!("expected {{\"key_id\": \"…\"}}: {e}")),
    };
    if let Err(r) = introduction_of(&req.introduction) {
        return r;
    }
    let other = req.key_id.trim();
    // Oneself, or this machine's own node key (a node is not a person to
    // chat with; the person's agent has its own key).
    if other == owner.key_id || crate::node_key::wire_identity() == Some(other) || st.rooms.mesh_runtime().is_some_and(|m| m.key_id() == other) {
        return refuse(StatusCode::BAD_REQUEST, "chat.with_self", "You can't start a chat with yourself.".to_owned());
    }
    if req.dry_run {
        // The other person already asked: opening the chat accepts their
        // invitation (0.5's joiner side), so two people who both press "open
        // chat" share one room, whoever pressed first.
        if let Err(e) = st.rooms.read_mail(&pen).await {
            tracing::info!(error = %e, "chat: mail not read");
        }
        let held = st.rooms.pair_room(&owner.key_id, other).await.ok().flatten();
        let asked = match st.rooms.acceptable_invitation(&owner.key_id, other).await {
            Ok(rooms::Theirs::Proven(inv)) => Some(inv),
            Ok(rooms::Theirs::None | rooms::Theirs::Waits) | Err(_) => None,
        };
        let seated = held.as_ref().is_some_and(|r| r.roster.len() >= 2);
        let (state, community) = match (&asked, &held) {
            (Some(inv), _) => ("would_accept", Some(inv.room.clone())),
            (None, Some(r)) if seated => ("already_member", Some(r.group.clone())),
            (None, Some(r)) => ("would_invite", Some(r.group.clone())),
            (None, None) => ("would_found", None),
        };
        return Json(serde_json::json!({
            "dry_run": true,
            "state": state,
            "would_found": held.is_none() && asked.is_none(),
            "would_invite": asked.is_none() && !seated,
            "would_accept": asked.is_some(),
            "already_member": asked.is_none() && seated,
            "community_id": community,
        }))
        .into_response();
    }
    // Both are in it already: nothing to send, and no request to follow (the
    // app opens a chat it has the same way).
    if let Ok(rooms::PairState::Seated(room)) = st.rooms.pair_state(&owner.key_id, other).await {
        // A request that led here is answered, whichever way it came about.
        crate::connect_requests::answered(&st.rooms, &room.group, true).await;
        let me = st.rooms.speaker(&room, &owner.key_id).await.ok().flatten();
        let mut v = opened_json(&room.group, room.name.clone(), me, false, true, None, serde_json::Value::Null);
        if let (true, Some(o)) = (req.connect_request, v.as_object_mut()) {
            o.insert("request".into(), serde_json::Value::Null);
        }
        return Json(v).into_response();
    }
    // 0.7.8: a device that joined the person's others and has not heard from one
    // of them yet does not know that there is no chat: it founds none.
    if let Some(resp) = getting_chats(&st, &owner, other, req.create, req.connect_request).await {
        return resp;
    }
    let ask = crate::connect_requests::Ask {
        owner: owner.key_id.clone(),
        person: other.to_owned(),
        request_id: crate::connect_requests::id_of(&headers),
        introduction: req.introduction,
        pen: Some(pen),
    };
    let mut joined = match crate::connect_requests::start_apart(&st.rooms, ask).await {
        Ok(j) => j,
        Err(r) => return answer(r),
    };
    let p = if req.connect_request {
        crate::connect_requests::wait(&mut joined, began + crate::connect_requests::ROOM_WAIT, crate::connect_requests::has_a_room).await
    } else {
        // First the room, then a few seconds more for the invitation: an app
        // up to 0.7.0 gets its chat even where the contact cannot be found yet.
        let last = began + crate::connect_requests::INVITE_WAIT;
        crate::connect_requests::wait(&mut joined, last, crate::connect_requests::has_a_room).await;
        let settled = crate::connect_requests::invitation_settled(joined.want());
        let until = last.min(tokio::time::Instant::now() + crate::connect_requests::INVITE_WAIT_WITH_A_ROOM);
        crate::connect_requests::wait(&mut joined, until, settled).await
    };
    let room = match p.rec.community_id.as_deref() {
        Some(id) => st.rooms.view(id).await.ok().flatten(),
        None => None,
    };
    let me = match &room {
        Some(r) => st.rooms.speaker(r, &owner.key_id).await.ok().flatten(),
        None => None,
    };
    let fresh = p.founded && !joined.joined;
    match opened(&p, room.as_ref(), me, fresh, req.connect_request) {
        Opened::Said(code, v) => (code, Json(v)).into_response(),
        Opened::Refused(r) => answer(r),
        Opened::Stopped(why) => {
            // The words are the reason's own (`connect_requests::REASONS`).
            (StatusCode::CONFLICT, Json(serde_json::json!({ "error": crate::connect_requests::words(&why), "reason_id": why }))).into_response()
        }
        Opened::NotYet => refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "connect.still_preparing",
            "This chat is still being prepared on this device. Try again in a moment.",
        ),
    }
}

/// How long an app from before 0.7.8, which cannot ask its person, is held off
/// founding a chat while no other device of theirs is in reach.
const HELD_OFF_MS: u64 = 2 * 60 * 1000;

/// How long a press waits by itself for another device of the person to name
/// their chats.
const OWN_DEVICE_WAIT: std::time::Duration = std::time::Duration::from_secs(3);

/// The answer while this device is getting its person's chats from another one of
/// theirs and holds none with `other`; `None`: go on.
async fn getting_chats(st: &ChatState, owner: &Owner, other: &str, create: Option<bool>, connect: bool) -> Option<Response> {
    let (mut since, _) = st.rooms.catching_up_with(&owner.key_id, other).await?;
    // A device that is linked answers within a second or two (it was asked just
    // now): waited for here, so that an app from before 0.7.8 is not told no for
    // a moment's work.
    let until = tokio::time::Instant::now() + OWN_DEVICE_WAIT;
    loop {
        match st.rooms.pair(&owner.key_id, other).await {
            Ok(p) if p.id().is_some() => return None,
            _ => {}
        }
        if tokio::time::Instant::now() >= until || !st.rooms.own_device_in_reach(&owner.key_id).await {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        since = st.rooms.catching_up_with(&owner.key_id, other).await?.0;
    }
    if !st.rooms.own_device_in_reach(&owner.key_id).await {
        // Nobody answers. The person said yes to a new one all the same, or
        // cannot be asked and has waited: two rooms are one chat later anyway.
        if create == Some(true) || now_ms().saturating_sub(since) > HELD_OFF_MS {
            st.rooms.catch_up_ended(&owner.key_id).await;
            return None;
        }
    }
    let waits = st.rooms.catching_up_with(&owner.key_id, other).await.unwrap_or((since, true));
    let why = crate::connect_requests::reason::GETTING_CHATS;
    if connect {
        return Some(
            (
                StatusCode::ACCEPTED,
                Json(serde_json::json!({
                    "community_id": serde_json::Value::Null,
                    "state": "getting_chats",
                    "catching_up": catching_up_of(st, owner, waits).await,
                })),
            )
                .into_response(),
        );
    }
    Some(refuse(StatusCode::SERVICE_UNAVAILABLE, why, crate::connect_requests::words(why)))
}

/// `POST /v1/chat {"create": false}`: the chat with this person, if there is one.
/// A tap finds; it never begins (0.7.7: a tap on a nameless contact invited
/// somebody). `state`:
/// - `chat`: both are in it (`community_id`);
/// - `waiting_for_them`: this person's own invitation, or their own room, waits
///   for the other; `invitation_stands`;
/// - `invited_by_them`: their invitation waits for an answer (`community_id` is
///   its room, `proven`);
/// - `accepted`: this person said yes; the seat is on its way;
/// - `waiting_for_details`: somebody in their chat is not known here yet;
///   nothing is sent or opened until they are;
/// - `getting_chats`: this device is still getting them (`catching_up`);
/// - `none`.
/// A store that does not answer is an error, never `none`.
async fn find_chat(st: &ChatState, owner: &Owner, other: &str) -> Response {
    let pair = match st.rooms.pair_weighed(&owner.key_id, other).await {
        Ok(p) => p,
        Err(r) => return answer(r),
    };
    let found = |state: &str, id: Option<&str>| {
        serde_json::json!({ "state": state, "community_id": id, "already_member": state == "chat", "freshly_created": false, "cohort_scope": "community" })
    };
    if pair.usable() {
        let room = pair.write_room();
        let me = match room {
            Some(r) => st.rooms.speaker(r, &owner.key_id).await.ok().flatten(),
            None => None,
        };
        let mut v = found("chat", room.map(|r| r.group.as_str()));
        v["community_name"] = serde_json::json!(room.and_then(|r| r.name.clone()));
        v["member_key_ids"] = serde_json::json!(me.into_iter().collect::<Vec<_>>());
        return Json(v).into_response();
    }
    if let Some(room) = &pair.unproven {
        return Json(found("waiting_for_details", Some(room))).into_response();
    }
    let getting = matches!(pair.choice, rooms::one_chat::Choice::Chat { .. });
    if !getting {
        let invited = match st.rooms.invitations().await {
            Ok(i) => i,
            Err(r) => return answer(r),
        };
        for inv in invited.iter().filter(|i| i.pair_with.as_deref() == Some(other)) {
            if st.rooms.standing(inv).await == rooms::Standing::Yes {
                let mut v = found("invited_by_them", Some(&inv.room));
                v["proven"] = serde_json::json!(st.rooms.inviter_proven_lately(inv).await.told() == Some(true));
                return Json(v).into_response();
            }
        }
        for r in &pair.rooms {
            if st.rooms.seating(&r.facts.id, &owner.key_id).await.unwrap_or(false) {
                return Json(found("accepted", Some(&r.facts.id))).into_response();
            }
        }
        if let rooms::one_chat::Choice::Half { id } = &pair.choice {
            let mut v = found("waiting_for_them", Some(id));
            let gives_way = pair.rooms.iter().any(|r| r.facts.id == *id && (r.facts.gives_way || r.facts.locked));
            v["invitation_stands"] = serde_json::json!(!gives_way);
            return Json(v).into_response();
        }
    }
    let waits = st.rooms.catching_up_with(&owner.key_id, other).await;
    if getting || waits.is_some() {
        let mut v = found("getting_chats", None);
        if let Some(w) = waits {
            v["catching_up"] = catching_up_of(st, owner, w).await;
        }
        return Json(v).into_response();
    }
    if pair.undecided {
        return refuse(StatusCode::SERVICE_UNAVAILABLE, "community.undecided", "The room has no member list yet.");
    }
    Json(found("none", None)).into_response()
}

/// What `POST /v1/chat` answers.
enum Opened {
    /// This status and body.
    Said(StatusCode, serde_json::Value),
    /// The rooms' own refusal: there is no room to name.
    Refused(Refusal),
    /// The request stopped before there was a room: the reason's id.
    Stopped(String),
    /// Nothing yet, for a caller who cannot read a 202.
    NotYet,
}

/// The answer to an open whose request stands at `p`. `connect`: the caller
/// asked with `connect_request`. A 202 is said to such a caller ONLY: an app
/// from before it reads no answer without a `community_id`.
fn opened(p: &crate::connect_requests::Progress, room: Option<&RoomView>, me: Option<String>, fresh: bool, connect: bool) -> Opened {
    use crate::connect_requests::Stage;
    let rec = &p.rec;
    let request = |mut v: serde_json::Value, state: Option<&str>| {
        if let (true, Some(o)) = (connect, v.as_object_mut()) {
            if let Some(s) = state {
                o.insert("state".into(), serde_json::json!(s));
            }
            o.insert("request".into(), rec.json());
        }
        v
    };
    let Some(community) = rec.community_id.as_deref() else {
        return match (&p.refusal, rec.stage.over(), &rec.reason) {
            // Under way, and the caller can follow it.
            (_, false, _) if connect => {
                Opened::Said(StatusCode::ACCEPTED, request(serde_json::json!({ "community_id": serde_json::Value::Null }), None))
            }
            (Some(r), _, _) => Opened::Refused(r.clone()),
            (None, true, Some(why)) => Opened::Stopped(why.clone()),
            _ => Opened::NotYet,
        };
    };
    // This person accepted the other's own invitation (they asked first), or
    // had, and their seat is on its way.
    let seated = room.is_some_and(|r| r.roster.len() >= 2 && me.as_ref().is_some_and(|m| r.roster.contains(m)));
    if rec.stage == Stage::Accepted && (p.reply.is_some() || !seated) {
        return Opened::Said(
            StatusCode::OK,
            request(
                serde_json::json!({
                    "state": "accepted",
                    "community_id": community,
                    "community_name": p.name.clone().or_else(|| room.and_then(|r| r.name.clone())),
                    "cohort_scope": "community",
                    "freshly_created": false,
                    "already_member": false,
                    "reply_id": p.reply,
                    "invitation_id": serde_json::Value::Null,
                    "invitation_refused": serde_json::Value::Null,
                    "awaiting": "the group's widening",
                }),
                None,
            ),
        );
    }
    let invitation = rec.envelopes.first().filter(|_| !seated).cloned();
    // To a caller who follows the request, "still under way" is no refusal: its
    // `request` says where it stands.
    let refused = if seated || invitation.is_some() || (connect && !rec.stage.over()) {
        serde_json::Value::Null
    } else if let (true, Some(why)) = (rec.stage.over(), &rec.reason) {
        serde_json::json!({ "reason_id": why, "error": crate::connect_requests::words(why) })
    } else if let Some(r) = p.refusal.as_ref().filter(|_| p.tries_ended > 0) {
        // The try this call saw did not get through; the request goes on
        // (the detail names it).
        serde_json::json!({ "reason_id": r.reason, "error": r.detail })
    } else {
        let (id, text) = STILL_TRYING;
        serde_json::json!({ "reason_id": id, "error": text })
    };
    let v = opened_json(community, room.and_then(|r| r.name.clone()), me, fresh, seated, invitation, refused);
    Opened::Said(StatusCode::OK, request(v, (!seated).then_some("invited")))
}

/// `invitation_refused` when the caller's time ran out before the first try
/// did: nothing failed, and the node goes on.
const STILL_TRYING: (&str, &str) =
    ("connect.still_trying", "The invitation hasn't gone out yet. This device keeps trying by itself.");

/// The answer for a room of two that is there (0.7.6's members).
fn opened_json(
    community: &str,
    name: Option<String>,
    me: Option<String>,
    fresh: bool,
    seated: bool,
    invitation: Option<String>,
    refused: serde_json::Value,
) -> serde_json::Value {
    serde_json::json!({
        "community_id": community,
        "community_name": name,
        "member_key_ids": me.into_iter().collect::<Vec<_>>(),
        "cohort_scope": "community",
        "freshly_created": fresh,
        "already_member": seated,
        "invitation_refused": refused,
        "invitation_id": invitation,
    })
}

// ─── Messages ───────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct FileUpload {
    name: String,
    #[serde(default)]
    mime: Option<String>,
    #[serde(default)]
    format: Option<String>,
    data_base64: String,
}

#[derive(Debug, Deserialize)]
struct SendMessageRequest {
    #[serde(default)]
    body: String,
    #[serde(default)]
    content_type: Option<String>,
    /// NEW in 0.6: the row this message answers.
    #[serde(default)]
    reply_to: Option<String>,
    /// NEW in 0.6: a reaction (an emoji) instead of text; `reply_to` names
    /// the message reacted to.
    #[serde(default)]
    reaction: Option<String>,
    /// NEW in 0.6: a small file inline in the message.
    #[serde(default)]
    file: Option<FileUpload>,
}

fn decode_b64(s: &str) -> Result<Vec<u8>, Response> {
    base64::engine::general_purpose::STANDARD
        .decode(s.trim())
        .map_err(|e| malformed(format!("data_base64: {e}")))
}

async fn send_message(
    State(st): State<ChatState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    let (owner, pen) = match writer(&st, &headers).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    read_mail(&st, &owner, &pen).await;
    let req: SendMessageRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return malformed(format!("expected {{\"body\": \"…\"}}: {e}")),
    };
    if req
        .content_type
        .as_deref()
        .is_some_and(|c| c != "text/plain")
    {
        return refuse(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "chat.unsupported_content_type",
            "Only plain text messages are supported. That content type was refused.",
        );
    }
    let room = match room_to_write_in(&st, &owner, &pen, &id).await {
        Ok(r) => r,
        Err(r) => return r,
    };
    let answers = match req.reply_to.as_deref().map(rooms::row_of_hex) {
        Some(None) => return malformed("reply_to is a row id (64 hex)"),
        Some(Some(r)) => Some(r),
        None => None,
    };
    let inner = if let Some(e) = req.reaction.as_deref() {
        if answers.is_none() {
            return malformed("a reaction names the message it reacts to in reply_to");
        }
        rooms::reaction_inner(e)
    } else if let Some(f) = &req.file {
        let data = match decode_b64(&f.data_base64) {
            Ok(d) => d,
            Err(r) => return r,
        };
        if data.len() > rooms::MAX_INLINE_FILE_BYTES {
            return refuse(
                StatusCode::PAYLOAD_TOO_LARGE,
                "chat.file_too_large_inline",
                format!(
                    "a file in a message is at most {} bytes; a larger one goes through POST /v1/chat/{{room}}/files",
                    rooms::MAX_INLINE_FILE_BYTES
                ),
            );
        }
        if data.len() + req.body.len() > rooms::MAX_FILE_AND_TEXT_BYTES {
            return refuse(
                StatusCode::PAYLOAD_TOO_LARGE,
                "chat.file_too_large_inline",
                format!(
                    "a file in a message and its words are at most {} bytes together",
                    rooms::MAX_FILE_AND_TEXT_BYTES
                ),
            );
        }
        rooms::file_inner(&f.name, &crate::media_gate::type_as_sent(f.mime.as_deref().or(f.format.as_deref()), &data), &data, &req.body)
    } else {
        if req.body.is_empty() || req.body.len() > rooms::MAX_TEXT_BYTES {
            return refuse(
                StatusCode::BAD_REQUEST,
                "chat.message_size",
                format!("a message is 1 to {} bytes", rooms::MAX_TEXT_BYTES),
            );
        }
        rooms::text_inner(&req.body)
    };
    match st.rooms.send(&room, &pen, &inner, answers).await {
        Ok(sent) => {
            // Whoever it is for may be away and be tried only now and then.
            st.rooms.reach_now(&room.group);
            let id_hex = rooms::hex_of(&sent.id);
            let mut message = match st.rooms.just_sent(&room, &sent.id).await {
                Ok(Some(m)) => Some(message_json(&st.rooms, &room, &owner, &m)),
                _ => match st.rooms.messages(&room, &owner.key_id).await {
                    Ok(ms) => ms
                        .iter()
                        .find(|m| m.id == sent.id)
                        .map(|m| message_json(&st.rooms, &room, &owner, m)),
                    Err(_) => None,
                },
            };
            if let Some(m) = message.as_mut() {
                crate::room_moderation::hold_items(&st.rooms, &room, &owner.key_id, std::slice::from_mut(m)).await;
            }
            Json(serde_json::json!({
                "attestation_id": id_hex,
                "community_id": room.group,
                "cohort_scope": "community",
                "message": message,
                "fully_readable": sent.excluded.is_empty(),
                "excluded_key_ids": sent.excluded,
            }))
            .into_response()
        }
        Err(r) => answer(r),
    }
}

fn inner_text(v: &Value, k: &str) -> Option<String> {
    v.get_text(k).and_then(Value::as_text).map(str::to_owned)
}

fn message_json(rooms: &rooms::RoomsHost, room: &RoomView, owner: &Owner, m: &Message) -> serde_json::Value {
    // The person behind the author key, when known on this node: in a public
    // room the author key is the person; in a private room it is a room key,
    // named only once its binding is opened here (the reader's own words are
    // the reader's). Absent otherwise.
    let author_person: Option<String> = if !room.private {
        Some(m.author.clone())
    } else if m.mine {
        Some(owner.key_id.clone())
    } else {
        rooms.person_behind(&room.group, &m.author)
    };
    let inner = m.inner.as_ref();
    let kind = inner.and_then(|v| inner_text(v, "t"));
    let body = match kind.as_deref() {
        Some("text") => inner.and_then(|v| inner_text(v, "text")),
        Some("file") => Some(inner.and_then(|v| inner_text(v, "text")).unwrap_or_default()),
        _ => None,
    };
    let reaction = match kind.as_deref() {
        Some("reaction") => inner.and_then(|v| inner_text(v, "emoji")),
        _ => None,
    };
    let file = match (kind.as_deref(), m.dimension.as_str()) {
        (Some("file"), _) | (_, rooms::FILE_DIMENSION) => inner.map(|v| {
            serde_json::json!({
                "name": inner_text(v, "name"),
                "mime": inner_text(v, "mime").or_else(|| inner_text(v, "format")),
                "size": v.get_text("size").and_then(Value::as_u64),
                "sha256": inner_text(v, "sha256").or_else(|| inner_text(v, "digest")),
                // Where the bytes are read: `GET /v1/chat/{room}/files/{id}`
                // with this id, for a file sent in a message and for a room
                // file alike. `in_message`: the bytes ride in the message
                // (they are wherever the message opens, nothing is pulled).
                "attestation_id": rooms::hex_of(&m.id),
                "in_message": kind.as_deref() == Some("file"),
                "bytes_in_row": (kind.as_deref() == Some("file")).then_some(true),
                // 0.7.10: how large a picture is, and what to draw until it is
                // here. Null where this node has made no copy of it yet: a list
                // never makes one.
                "picture": crate::renditions::known(
                    &rooms::hex_of(&m.id),
                    inner_text(v, "mime").or_else(|| inner_text(v, "format")).as_deref(),
                ),
            })
        }),
        _ => None,
    };
    let viewer_ops: Vec<&str> = if m.mine && m.status == "live" && owner.caller.actor.is_none() {
        vec!["supersede", "withdraw", "recant"]
    } else {
        Vec::new()
    };
    let unopened = if m.status == "live" { m.unopened } else { None };
    let mut out = serde_json::json!({
        "attestation_id": rooms::hex_of(&m.id),
        "attesting_key_id": m.author,
        "attested_key_id": m.author,
        "attestation_type": if m.edits.is_some() { "supersedes" } else { "scores" },
        "subject_key_ids": [],
        "cohort_scope": "community",
        "community_id": room.group,
        "status": m.status,
        "status_attestation_id": m.status_row.as_ref().map(rooms::hex_of),
        "edits": m.edits.as_ref().map(rooms::hex_of),
        "viewer_ops": viewer_ops,
        "body": if m.status == "live" { body } else { None },
        "unopened_reason": unopened,
        "content_type": "text/plain",
        "asserted_at": rfc3339(m.asserted_at_ms),
        "author": m.author,
        "mine": m.mine,
        "kind": "message",
        "author_kind": if room.private { "voice" } else { "person" },
        "relation": if m.mine { "self" } else { "other" },
        "author_duties": room.duty_holders.iter().filter(|(_, ks)| ks.contains(&m.author)).map(|(d, _)| d.clone()).collect::<Vec<_>>(),
        "reply_to": m.answers.as_ref().map(rooms::hex_of),
        "reaction": reaction,
        // Nothing of a file that was taken back, also not on its author's own
        // devices, which keep a copy: an app draws a picture for as long as its
        // row names one.
        "file": if m.status == "live" { file } else { None },
        (ciris_persist::federation::envelope::paths::DIMENSION): m.dimension,
    });
    if let (Some(p), Some(o)) = (author_person, out.as_object_mut()) {
        // The name to show for the author (0.6.7), null when none: present
        // exactly when `author_person` is.
        o.insert("author_name".into(), serde_json::json!(rooms.display_name(&owner.key_id, &p)));
        o.insert("author_person".into(), serde_json::json!(p));
    }
    out
}

async fn list_messages(State(st): State<ChatState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let owner = match reader(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    read_mail_unless_busy(&st, &headers, &owner).await;
    let room = id.clone();
    let read = |st: ChatState, owner: Owner| async move { tagged(messages(&st, &owner, &room).await).await };
    unless_held(&headers, st.list_once(&owner, "chat/messages", &id, read).await)
}

async fn messages(st: &ChatState, owner: &Owner, id: &str) -> Response {
    // 0.7.8: every room of two with the person, in one order: the message's own
    // time, then its id. A room read alone keeps the order it has.
    let (room, all) = match chat_and_rooms(st, owner, id).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let mut ordered: Vec<(u64, String, serde_json::Value)> = Vec::new();
    for r in &all {
        let ms = match st.rooms.messages(r, &owner.key_id).await {
            Ok(m) => m,
            Err(e) if r.group == room.group => return answer(e),
            Err(e) => {
                // An older room that does not read keeps nobody from the chat.
                tracing::warn!(refusal = %e, room = %r.group, "one chat: an older room of the two does not read now; its messages are missing from this answer");
                continue;
            }
        };
        // What was taken back in a room nobody else ever came into is shown to
        // nobody, not even as taken back: it is said again in the chat
        // (`RoomsHost::say_again_what_nobody_heard`).
        let alone = all.len() > 1 && r.group != room.group && r.roster.len() < 2;
        let shown: Vec<&Message> =
            ms.iter().filter(|m| m.dimension != rooms::FILE_DIMENSION && !(alone && m.status != "live")).collect();
        let mut json: Vec<serde_json::Value> = shown.iter().map(|m| message_json(&st.rooms, r, owner, m)).collect();
        crate::room_moderation::hold_items(&st.rooms, r, &owner.key_id, &mut json).await;
        ordered.extend(shown.iter().zip(json).map(|(m, j)| (m.asserted_at_ms, rooms::hex_of(&m.id), j)));
    }
    if all.len() > 1 {
        ordered.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
    }
    let messages: Vec<serde_json::Value> = ordered.into_iter().map(|(_, _, j)| j).collect();
    Json(serde_json::json!({
        "community_id": room.group,
        "cohort_scope": "community",
        "kind": "room",
        "messages": messages,
        "total": messages.len(),
        "ready": true,
        "epoch": st.rooms.current_epoch(&room, &owner.key_id).await.ok().flatten(),
        "withdraw_effect": withdraw_effect(),
    }))
    .into_response()
}

/// What a withdraw (or recant) does on THIS node's persist, for the
/// client's confirm sheet (CC's confirm rule turns on it). Persist 62.0.3:
/// a message's words and a file's bytes are removed at every holder but the
/// signer, whose own copy is kept and served to nobody (62.0.2 kept a
/// message's body everywhere: `body_kept` / `bytes_cut_at_author`).
fn withdraw_effect() -> serde_json::Value {
    serde_json::json!({
        "message": "words_removed_except_signer",
        "file": "bytes_removed_except_signer",
    })
}

// ─── A further voice on a pending roster change (rev 14) ─────────────────────

/// The pending routes' gate: an owner session with the person's pen, and a
/// room this node holds in which the person has a seated key. A room not held
/// is 404 `community.not_found`; a room held where the person is not seated
/// is 404 `community.not_a_member`.
async fn pending_gate(st: &ChatState, headers: &HeaderMap, id: &str) -> Result<(Owner, Writer, RoomView), Response> {
    let (owner, pen) = writer(st, headers).await?;
    // The app asks for the list every few seconds and a person presses "yes" on what it
    // shows: neither waits for a mail pass. In a room of fourteen that was half a minute,
    // and each ask ran one more (CIRISServer#1121).
    read_mail_unless_busy(st, headers, &owner).await;
    if let Some(room) = one_chat_of(st, &owner, id).await?.and_then(|p| p.write_room().cloned()) {
        return Ok((owner, pen, room));
    }
    // A room left here voices nothing, even while its resignation is owed.
    if st.rooms.left_here(id, &owner.key_id).await {
        return Err(left_room(id));
    }
    let Some(room) = st.rooms.view(id).await.map_err(answer)? else {
        return Err(refuse(StatusCode::NOT_FOUND, "community.not_found", format!("no room {id:?} on this node")));
    };
    let me = st.rooms.speaker(&room, &owner.key_id).await.map_err(answer)?;
    if !me.is_some_and(|k| room.roster.contains(&k)) {
        return Err(refuse(
            StatusCode::NOT_FOUND,
            "community.not_a_member",
            format!("you hold no seated key in room {id:?} on this node"),
        ));
    }
    Ok((owner, pen, room))
}

/// `GET /v1/chat/{room}/pending`: the room's pending widenings and removals
/// (persist `seats::pending_of`), each with whether the caller may voice it.
async fn list_pending(State(st): State<ChatState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let (_, pen, room) = match pending_gate(&st, &headers, &id).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    match st.rooms.pending(&room, &pen).await {
        Ok(p) => Json(serde_json::json!({
            "community_id": room.group,
            "pending": p,
            "waiting_on_you": p.iter().filter(|c| c.may_voice).count(),
        }))
        .into_response(),
        Err(r) => answer(r),
    }
}

/// `POST /v1/chat/{room}/pending/{row}/voice`: sign the pending change with
/// the caller's key for the room (persist `ask::produce::further_voice`) and
/// put it. Refusals: 409 `community.not_pending`, 409
/// `community.already_voiced`, 409 `community.subject_may_not_voice`.
async fn voice_pending(
    State(st): State<ChatState>,
    headers: HeaderMap,
    Path((id, row)): Path<(String, String)>,
) -> Response {
    let (_, pen, room) = match pending_gate(&st, &headers, &id).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let Some(rid) = rooms::row_of_hex(&row) else {
        return refuse(StatusCode::CONFLICT, "community.not_pending", format!("{row:?} is no row id"));
    };
    match st.rooms.voice_pending(&room, &pen, &rid).await {
        Ok(v) => Json(serde_json::json!({
            "community_id": room.group,
            "attestation_id": v.row,
            "leaf": v.leaf,
            "concluded": v.concluded,
            "voices": v.voices,
        }))
        .into_response(),
        Err(r) => answer(r),
    }
}

#[derive(Debug, Default, Deserialize)]
struct ReviseRequest {
    #[serde(default)]
    body: Option<String>,
}

async fn revise_message(
    State(st): State<ChatState>,
    headers: HeaderMap,
    Path((id, row, action)): Path<(String, String, String)>,
    body: axum::body::Bytes,
) -> Response {
    let (owner, pen) = match writer(&st, &headers).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let Some(target) = rooms::row_of_hex(&row) else {
        return malformed("the message id is a row id (64 hex)");
    };
    let room = match room_of_item(&st, &owner, &id, &target).await {
        Ok(r) => r,
        Err(r) => return r,
    };
    let req: ReviseRequest = serde_json::from_slice(&body).unwrap_or_default();
    let (op, out) = match action.as_str() {
        "supersede" => {
            let Some(text) = req.body.filter(|b| !b.is_empty()) else {
                return malformed("supersede carries the new body");
            };
            (
                "supersedes",
                st.rooms
                    .edit(&room, &pen, &target, &rooms::text_inner(&text))
                    .await,
            )
        }
        "withdraw" => ("withdraws", st.rooms.retract(&room, &pen, &target, false).await),
        "recant" => ("recants", st.rooms.retract(&room, &pen, &target, true).await),
        _ => {
            return refuse(
                StatusCode::NOT_FOUND,
                "chat.unknown_revision_op",
                "a message is revised by supersede, withdraw or recant",
            )
        }
    };
    match out {
        Ok(new) => {
            let mut v = serde_json::json!({
                "attestation_id": rooms::hex_of(&new),
                "community_id": room.group,
                "op": action,
            });
            v[op] = serde_json::json!(row);
            Json(v).into_response()
        }
        Err(r) => answer(r),
    }
}

// ─── Files ──────────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct FileRequest {
    name: String,
    #[serde(default)]
    format: Option<String>,
    data_base64: String,
}

/// The largest request body `POST /v1/chat/{id}/files` reads: the media
/// policy's largest file (100 MB) as base64, with room for the JSON around it.
pub const UPLOAD_BODY_MAX: usize = 140 * 1024 * 1024;

async fn upload_file(
    State(st): State<ChatState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    let (owner, pen) = match writer(&st, &headers).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let req: FileRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return malformed(format!("expected {{\"name\", \"format\"?, \"data_base64\"}}: {e}")),
    };
    let data = match decode_b64(&req.data_base64) {
        Ok(d) => d,
        Err(r) => return r,
    };
    if data.len() as u64 > crate::media_gate::ROOM_FILE_MAX_BYTES {
        return refuse(
            StatusCode::PAYLOAD_TOO_LARGE,
            "chat.file_too_large_inline",
            format!(
                "a room file is at most {} bytes (GET /v1/media/policy room_file_max_bytes)",
                crate::media_gate::ROOM_FILE_MAX_BYTES
            ),
        );
    }
    let room = match room_to_write_in(&st, &owner, &pen, &id).await {
        Ok(r) => r,
        Err(r) => return r,
    };
    let format = crate::media_gate::type_as_sent(req.format.as_deref(), &data);
    let put = st.rooms.put_file(&room, &pen, &req.name, &format, &data).await;
    if put.is_ok() {
        st.rooms.wake_the_others(&room.group, crate::wake::Kind::Message);
    }
    match put {
        Ok(row) => (
            StatusCode::CREATED,
            Json(serde_json::json!({
                "attestation_id": rooms::hex_of(&row),
                "community_id": room.group,
                "size": data.len(),
                "inline": false,
                "bytes_in_row": bytes_in_row(&st, &row).await,
            })),
        )
            .into_response(),
        Err(r) => answer(r),
    }
}

/// The file rows of `id`'s chat, each with its own room.
async fn files(st: &ChatState, owner: &Owner, id: &str) -> Result<(RoomView, Vec<(RoomView, Vec<Message>)>), Response> {
    let (room, all) = chat_and_rooms(st, owner, id).await?;
    let mut out = Vec::with_capacity(all.len());
    for r in all {
        let ms = st.rooms.messages(&r, &owner.key_id).await.map_err(answer)?;
        out.push((r, ms.into_iter().filter(|m| m.dimension == rooms::FILE_DIMENSION).collect()));
    }
    Ok((room, out))
}

/// The room of `id`'s chat that holds the file `row`, with its file rows AND
/// its messages that carry a file (`{"t":"file"}`): what `GET …/files/{id}`
/// reads bytes for.
async fn files_and_messages_with_a_file(st: &ChatState, owner: &Owner, id: &str, row: &str) -> Result<(RoomView, Vec<Message>), Response> {
    let room = match rooms::row_of_hex(row) {
        Some(r) => room_of_item(st, owner, id, &r).await?,
        None => room_as_chat_member(st, owner, id).await?,
    };
    let ms = st.rooms.messages(&room, &owner.key_id).await.map_err(answer)?;
    let has_file = |m: &Message| {
        m.dimension == rooms::FILE_DIMENSION
            || m.inner.as_ref().and_then(|v| inner_text(v, "t")).as_deref() == Some("file")
            // A message that was taken back has no words left that say it was a
            // file. The one asked for is kept, so that its reader hears "taken
            // back" and not "there is none".
            || (m.status != "live" && (rooms::hex_of(&m.id) == row || rooms::hex_of(&m.original) == row))
    };
    Ok((room, ms.into_iter().filter(has_file).collect()))
}

/// `bytes_in_row` for a file row: true when its bytes travel with the row
/// (the file opens on every device that holds the row), false when they are
/// a separate blob another device must fetch. `None` when the row is not a
/// held file row.
async fn bytes_in_row(st: &ChatState, row: &ciris_persist::federation::edition2::names::RowId) -> Option<bool> {
    let dir = st.engine.federation_directory();
    ciris_persist::ask::blobs::file_row_of(dir.as_ref(), row)
        .await
        .ok()
        .flatten()
        .map(|f| f.bytes.is_some())
}

/// [`file_json`] with `bytes_in_row`.
async fn file_json_full(st: &ChatState, room: &RoomView, m: &Message) -> serde_json::Value {
    let mut j = file_json(room, m);
    if let (Some(b), Some(o)) = (bytes_in_row(st, &m.id).await, j.as_object_mut()) {
        o.insert("bytes_in_row".into(), serde_json::json!(b));
    }
    j
}

fn file_json(room: &RoomView, m: &Message) -> serde_json::Value {
    let v = m.inner.as_ref();
    let get = |k: &str| v.and_then(|v| inner_text(v, k));
    serde_json::json!({
        "attestation_id": rooms::hex_of(&m.id),
        "community_id": room.group,
        "author": m.author,
        "name": get("name"),
        "format": get("format"),
        "size": v.and_then(|v| v.get_text("size")).and_then(Value::as_u64),
        "sha256": get("sha256"),
        "digest": get("digest"),
        "picture": if m.status == "live" {
            crate::renditions::known(&rooms::hex_of(&m.id), get("format").or_else(|| get("mime")).as_deref())
        } else {
            serde_json::Value::Null
        },
        "status": m.status,
        "unopened_reason": m.unopened,
        "asserted_at": rfc3339(m.asserted_at_ms),
    })
}

async fn list_files(State(st): State<ChatState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let owner = match reader(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let room = id.clone();
    let read = |st: ChatState, owner: Owner| async move { tagged(room_files(&st, &owner, &room).await).await };
    unless_held(&headers, st.list_once(&owner, "chat/files", &id, read).await)
}

async fn room_files(st: &ChatState, owner: &Owner, id: &str) -> Response {
    match files(st, owner, id).await {
        Ok((room, by_room)) => {
            let mut out = Vec::new();
            for (r, fs) in &by_room {
                let mut of_room = Vec::with_capacity(fs.len());
                for m in fs {
                    of_room.push(file_json_full(st, r, m).await);
                }
                crate::room_moderation::hold_items(&st.rooms, r, &owner.key_id, &mut of_room).await;
                out.extend(of_room);
            }
            Json(serde_json::json!({ "community_id": room.group, "files": out, "withdraw_effect": withdraw_effect() }))
                .into_response()
        }
        Err(r) => r,
    }
}

/// A file of a room, opened for its reader.
pub(crate) struct OpenedFile {
    pub(crate) id: ciris_persist::federation::edition2::names::RowId,
    pub(crate) room: String,
    /// Sent IN a message (its bytes are in the message's own body).
    pub(crate) in_message: bool,
    pub(crate) name: Option<String>,
    /// The type its row declares.
    pub(crate) declared: Option<String>,
    pub(crate) bytes: Vec<u8>,
    /// What moderation says of it for this reader; nothing that withholds it.
    pub(crate) hold: Option<crate::room_moderation::Hold>,
}

/// What a reader gets of a file.
pub(crate) enum FileRead {
    Open(OpenedFile),
    /// Withheld (or not to be decided yet): its bytes were not read.
    Withheld { id: ciris_persist::federation::edition2::names::RowId, room: String, in_message: bool, hold: crate::room_moderation::Hold },
}

/// **The one gate of a file's bytes**: a session, a seat in the room, the row
/// live and opened here, and no moderator's withhold. The original
/// ([`download_file`]) and its preview ([`crate::renditions`]) both pass it.
///
/// `patience`: how long a file that is not here is waited for while it is
/// fetched; the fetch goes on behind the answer. `None`: until it ended.
pub(crate) async fn open_file(
    st: &ChatState,
    headers: &HeaderMap,
    id: &str,
    row: &str,
    patience: Option<std::time::Duration>,
) -> Result<FileRead, Response> {
    let owner = reader(st, headers).await?;
    let (room, fs) = files_and_messages_with_a_file(st, &owner, id, row).await?;
    let Some(m) = fs.iter().find(|m| rooms::hex_of(&m.id) == row || rooms::hex_of(&m.original) == row) else {
        return Err(crate::auth::refusal::refuse_detail(
            StatusCode::NOT_FOUND,
            "files.not_found",
            "That file isn't in any of your rooms.",
            row,
        ));
    };
    // Taken back first: such a row does not open on its author's own devices
    // either, and "not here yet" would be waited for without end.
    if m.status != "live" {
        return Err(refuse(StatusCode::GONE, "files.withdrawn", format!("the file row is {}", m.status)));
    }
    // A `file:v1` row carries no bytes (CC): they are one blob on persist's
    // blob plane, addressed by the row's `digest`.
    if let Some(why) = m.unopened {
        return Err(refuse(StatusCode::CONFLICT, "files.bytes_not_held", format!("the file's row did not open: {why}")));
    }
    // A file sent IN a message: its bytes are in the message's own (sealed)
    // body, so they are here whenever the message opened here.
    let in_message = m.dimension != rooms::FILE_DIMENSION;
    // CC 4.5.13: a withheld (or undecided) file's bytes are not read, and not
    // served (CIRISServer#911).
    let hold = crate::room_moderation::holds_of(&st.rooms, &room, &owner.key_id, &[m.id]).await.remove(&m.id);
    let hold = match hold {
        Some(h) if crate::room_moderation::withholds(&h) => {
            return Ok(FileRead::Withheld { id: m.id, room: room.group, in_message, hold: h })
        }
        h => h,
    };
    let bytes = if in_message {
        match m.inner.as_ref().and_then(|v| v.get_text("data")).and_then(Value::as_bytes) {
            Some(b) => b.to_vec(),
            None => return Err(refuse(StatusCode::NOT_FOUND, "files.bytes_not_held", "This file's contents didn't come with it, so it can't be opened on this device.")),
        }
    } else {
        match patience {
            None => st.rooms.file_bytes(&room, &m.id).await,
            Some(p) => st.rooms.file_bytes_soon(&room, &m.id, p).await,
        }
        .map_err(answer)?
    };
    let get = |k: &str| m.inner.as_ref().and_then(|v| inner_text(v, k));
    Ok(FileRead::Open(OpenedFile {
        id: m.id,
        room: room.group,
        in_message,
        name: get("name"),
        declared: get("format").or_else(|| get("mime")),
        bytes,
        hold,
    }))
}

async fn download_file(
    State(st): State<ChatState>,
    headers: HeaderMap,
    Path((id, row)): Path<(String, String)>,
) -> Response {
    match open_file(&st, &headers, &id, &row, None).await {
        Ok(FileRead::Withheld { id, room, in_message, hold }) => {
            let mut out = serde_json::json!({
                "attestation_id": rooms::hex_of(&id),
                "community_id": room,
                "in_message": in_message,
                "data_base64": null,
            });
            crate::room_moderation::apply_hold(&mut out, &hold);
            Json(out).into_response()
        }
        Ok(FileRead::Open(f)) => {
            let mut out = serde_json::json!({
                "attestation_id": rooms::hex_of(&f.id),
                "community_id": f.room,
                "name": f.name,
                "format": f.declared,
                "in_message": f.in_message,
                "size": f.bytes.len(),
                "sha256": hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&f.bytes)),
                "data_base64": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &f.bytes),
            });
            // The hold was asked with the file: one page read.
            if let Some(h) = &f.hold {
                crate::room_moderation::apply_hold(&mut out, h);
            }
            Json(out).into_response()
        }
        Err(r) => r,
    }
}


// ─── The drive, notes and files by row (0.6 rev 17, CIRISServer#897) ─────────
//
// A file is a `file:v1` row in one of the person's rooms; its bytes are one
// blob on persist's blob plane at the row's digest. 0.6 has no separate drive
// object, so:
// - a person's SELF ROOMS are the private rooms they hold a seat in that the
//   node founded for that (named `self`, which nobody else may name a room)
//   and whose roster is one seat. A roster of one alone is not enough: a chat
//   waiting for its invitee, or a room founded alone, has one seat too, and a
//   note written there was read by whoever joined later;
// - `GET /v1/drive` lists the live file rows of the self rooms;
// - `GET /v1/notes` lists the live text rows of the self rooms (0.5's notes
//   were self-chat: the same row in the same room); `POST /v1/notes` writes
//   one into the first self room, `PUT|DELETE /v1/notes/{id}` edit or
//   withdraw one;
// - `GET /v1/files/{id}`, `/meta` and `/custody` find the row in ANY room the
//   person is in; `DELETE /v1/files/{id}` withdraws the person's own file row;
//   `POST /v1/files` takes the room in the body (`community_id`) and is the
//   room upload.

/// The person's self rooms: private rooms of one seat, founded as one.
async fn self_rooms(st: &ChatState, owner: &Owner) -> Result<Vec<RoomView>, Response> {
    // A drive is one person's view of their own reach: not a delegate's
    // (`drive_auth`'s rule 2).
    if owner.caller.actor.is_some() {
        return Err(refuse(StatusCode::FORBIDDEN, "drive.delegated_session", "A delegated sign-in can't open the drive or notes."));
    }
    let all = st.rooms.rooms_of(&owner.key_id).await.map_err(answer)?;
    Ok(all
        .into_iter()
        // `rooms_of` returns the rooms the person holds a seat in, so a roster
        // of one is theirs alone (a private room's roster names room keys,
        // not persons, so the count is the test, not a name).
        .filter(is_self_room)
        .collect())
}

/// A room the node founded as a self room and nobody else was seated in.
fn is_self_room(r: &RoomView) -> bool {
    r.private && r.roster.len() == 1 && r.name.as_deref() == Some(SELF_ROOM_NAME)
}

/// Whether a person may name a room `name`: `self` is the node's mark of a
/// self room.
fn name_is_reserved(name: &str) -> bool {
    name.trim().eq_ignore_ascii_case(SELF_ROOM_NAME)
}

/// The name a self room is founded under when the node founds it.
pub const SELF_ROOM_NAME: &str = "self";

/// The person's first self room, founded here when they have none (day 1:
/// a fresh install's first note or drive upload). Founding is serialized
/// per process, so two first writes at once found one room, not two.
async fn self_room_or_found(st: &ChatState, owner: &Owner, pen: &Writer) -> Result<RoomView, Response> {
    static FOUNDING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    if let Some(room) = self_rooms(st, owner).await?.into_iter().next() {
        return Ok(room);
    }
    let _one = FOUNDING.lock().await;
    if let Some(room) = self_rooms(st, owner).await?.into_iter().next() {
        return Ok(room);
    }
    let room = st.rooms.found(pen, SELF_ROOM_NAME, true).await.map_err(answer)?;
    tracing::info!(room = %room.group, "drive: founded the person's self room on their first write");
    Ok(room)
}

/// The row `id` (head or original of its chain) in any room the person is in.
async fn find_row(st: &ChatState, owner: &Owner, id: &str) -> Result<(RoomView, Message), Response> {
    let all = st.rooms.rooms_of(&owner.key_id).await.map_err(answer)?;
    for room in all {
        let ms = st.rooms.messages(&room, &owner.key_id).await.map_err(answer)?;
        if let Some(m) = ms.into_iter().find(|m| rooms::hex_of(&m.id) == id || rooms::hex_of(&m.original) == id) {
            return Ok((room, m));
        }
    }
    Err(crate::auth::refusal::refuse_detail(StatusCode::NOT_FOUND, "files.not_found", "That file isn't in any of your rooms.", id))
}

async fn find_file(st: &ChatState, owner: &Owner, id: &str) -> Result<(RoomView, Message), Response> {
    let (room, m) = find_row(st, owner, id).await?;
    if m.dimension != rooms::FILE_DIMENSION {
        return Err(refuse(StatusCode::NOT_FOUND, "files.not_found", format!("row {id} is not a file")));
    }
    Ok((room, m))
}

async fn read_drive(State(st): State<ChatState>, headers: HeaderMap) -> Response {
    let owner = match reader(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    st.list_once(&owner, "drive", "", |st, owner| async move { drive(&st, &owner).await }).await
}

async fn drive(st: &ChatState, owner: &Owner) -> Response {
    let rooms_ = match self_rooms(st, owner).await {
        Ok(r) => r,
        Err(r) => return r,
    };
    let mut files_ = Vec::new();
    for room in &rooms_ {
        match st.rooms.messages(room, &owner.key_id).await {
            Ok(ms) => {
                let mut here = Vec::new();
                for m in ms.iter().filter(|m| m.dimension == rooms::FILE_DIMENSION && m.status == "live") {
                    here.push(file_json_full(st, room, m).await);
                }
                crate::room_moderation::hold_items(&st.rooms, room, &owner.key_id, &mut here).await;
                files_.extend(here);
            }
            Err(r) => return answer(r),
        }
    }
    Json(serde_json::json!({
        "self_rooms": rooms_.iter().map(|r| r.group.clone()).collect::<Vec<_>>(),
        "files": files_,
        "total": files_.len(),
        "withdraw_effect": withdraw_effect(),
    }))
    .into_response()
}

async fn read_notes(State(st): State<ChatState>, headers: HeaderMap) -> Response {
    let owner = match reader(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    st.list_once(&owner, "notes", "", |st, owner| async move { notes(&st, &owner).await }).await
}

async fn notes(st: &ChatState, owner: &Owner) -> Response {
    let rooms_ = match self_rooms(st, owner).await {
        Ok(r) => r,
        Err(r) => return r,
    };
    let mut notes = Vec::new();
    for room in &rooms_ {
        match st.rooms.messages(room, &owner.key_id).await {
            Ok(ms) => {
                let mut here: Vec<serde_json::Value> = ms
                    .iter()
                    .filter(|m| m.dimension != rooms::FILE_DIMENSION && m.status == "live")
                    .filter(|m| m.inner.as_ref().and_then(|v| inner_text(v, "t")).as_deref() == Some("text"))
                    .map(|m| message_json(&st.rooms, room, owner, m))
                    .collect();
                crate::room_moderation::hold_items(&st.rooms, room, &owner.key_id, &mut here).await;
                notes.extend(here);
            }
            Err(r) => return answer(r),
        }
    }
    Json(serde_json::json!({
        "self_rooms": rooms_.iter().map(|r| r.group.clone()).collect::<Vec<_>>(),
        "notes": notes,
        "total": notes.len(),
    }))
    .into_response()
}

#[derive(Debug, Deserialize)]
struct NoteRequest {
    #[serde(alias = "text")]
    body: String,
}

async fn write_note(State(st): State<ChatState>, headers: HeaderMap, body: axum::body::Bytes) -> Response {
    let (owner, pen) = match writer(&st, &headers).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let req: NoteRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return malformed(format!("expected {{\"body\"}}: {e}")),
    };
    let room = match self_room_or_found(&st, &owner, &pen).await {
        Ok(r) => r,
        Err(r) => return r,
    };
    match st.rooms.send(&room, &pen, &rooms::text_inner(&req.body), None).await {
        Ok(sent) => (
            StatusCode::CREATED,
            Json(serde_json::json!({"attestation_id": rooms::hex_of(&sent.id), "community_id": room.group})),
        )
            .into_response(),
        Err(r) => answer(r),
    }
}

async fn update_note(
    State(st): State<ChatState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    let (owner, pen) = match writer(&st, &headers).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let req: NoteRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return malformed(format!("expected {{\"body\"}}: {e}")),
    };
    let (room, m) = match find_row(&st, &owner, &id).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    if !m.mine {
        return refuse(StatusCode::FORBIDDEN, "notes.not_yours", "Only the person who wrote a note can edit it.");
    }
    match st.rooms.edit(&room, &pen, &m.id, &rooms::text_inner(&req.body)).await {
        Ok(row) => Json(serde_json::json!({"attestation_id": rooms::hex_of(&row), "community_id": room.group})).into_response(),
        Err(r) => answer(r),
    }
}

/// `DELETE /v1/notes/{id}` and `DELETE /v1/files/{id}`: withdraw the
/// person's own row.
async fn withdraw_row(State(st): State<ChatState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let (owner, pen) = match writer(&st, &headers).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let (room, m) = match find_row(&st, &owner, &id).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    if !m.mine {
        return refuse(StatusCode::FORBIDDEN, "files.not_yours", "Only the person who shared a file can withdraw it.");
    }
    match st.rooms.retract(&room, &pen, &m.id, false).await {
        Ok(row) => Json(serde_json::json!({"withdrawn": rooms::hex_of(&m.id), "status_attestation_id": rooms::hex_of(&row)})).into_response(),
        Err(r) => answer(r),
    }
}

#[derive(Debug, Deserialize)]
struct RoomOf {
    /// Absent: the person's self room (founded on this first write if none).
    #[serde(default)]
    community_id: Option<String>,
}

/// `POST /v1/files`: the room upload, the room named in the body.
async fn write_file(State(st): State<ChatState>, headers: HeaderMap, body: axum::body::Bytes) -> Response {
    let to: RoomOf = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return malformed(format!("expected {{\"community_id\", \"name\", \"format\"?, \"data_base64\"}}: {e}")),
    };
    let id = match to.community_id {
        Some(id) => id,
        None => {
            let (owner, pen) = match writer(&st, &headers).await {
                Ok(x) => x,
                Err(r) => return r,
            };
            match self_room_or_found(&st, &owner, &pen).await {
                Ok(room) => room.group,
                Err(r) => return r,
            }
        }
    };
    upload_file(State(st), headers, Path(id), body).await
}

async fn read_file_by_row(State(st): State<ChatState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let owner = match reader(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let (room, _) = match find_file(&st, &owner, &id).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    download_file(State(st), headers, Path((room.group, id))).await
}

async fn file_meta_by_row(State(st): State<ChatState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let owner = match reader(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    match find_file(&st, &owner, &id).await {
        Ok((room, m)) => {
            let mut out = [file_json_full(&st, &room, &m).await];
            crate::room_moderation::hold_items(&st.rooms, &room, &owner.key_id, &mut out).await;
            let [out] = out;
            Json(out).into_response()
        }
        Err(r) => r,
    }
}

/// `GET /v1/files/{id}/custody`: which of the person's devices keep a copy.
///
/// **This device only, for now.** In a private room a receipt is signed by the
/// room key of the device that holds the bytes, and no row says which of the
/// person's devices a room key lives on; a key with no name would tell the person
/// nothing. Until 0.7.13 the answer was an empty list for every file: it read a
/// table of 0.5 that nothing fills. A file no receipt stands for answers an empty
/// `devices` list, never an invented one.
async fn file_custody_by_row(State(st): State<ChatState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    use ciris_persist::ask::blobs::{self, FileAddress};
    use ciris_persist::federation::custody_ack::CUSTODY_LIVE_SECS;
    let owner = match reader(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let (room, m) = match find_file(&st, &owner, &id).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let dir = st.engine.federation_directory();
    let f = match blobs::file_row_of(dir.as_ref(), &m.id).await {
        Ok(Some(f)) => f,
        Ok(None) => return refuse(StatusCode::NOT_FOUND, "files.not_found", id),
        Err(e) => return refuse(StatusCode::SERVICE_UNAVAILABLE, "files.blob_plane_failed", e.to_string()),
    };
    let digest = match f.address {
        FileAddress::Digest(d) => d,
        FileAddress::Stream(_) => {
            return refuse(
                StatusCode::CONFLICT,
                "files.custody_of_a_stream",
                "A large file is kept in parts, so there's no single list of who keeps it.",
            )
        }
    };
    let said = match st.rooms.own_receipt_of(&room.group, &owner.node_key_id, digest).await {
        Ok(s) => s,
        Err(e) => return crate::auth::refusal::refuse_detail(StatusCode::SERVICE_UNAVAILABLE, "files.custody_read_failed", "This device couldn't read who keeps copies of this file.", e),
    };
    let now_ms = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or_default();
    let devices: Vec<serde_json::Value> = said
        .iter()
        .map(|s| {
            let live = now_ms.saturating_sub(s.at_ms) <= u64::try_from(CUSTODY_LIVE_SECS).unwrap_or_default() * 1000;
            let reported = if s.here { "here" } else { "none" };
            serde_json::json!({
                "device_key_id": owner.node_key_id,
                "state": if live { reported } else { "stale" },
                "reported": reported,
                "size": s.size,
                "at": i64::try_from(s.at_ms).ok().and_then(chrono::DateTime::from_timestamp_millis).map(|t| t.to_rfc3339()),
                "live": live,
                "attestation_id": rooms::hex_of(&s.row),
            })
        })
        .collect();
    let here = devices.iter().filter(|d| d["state"] == "here").count();
    Json(serde_json::json!({
        "attestation_id": rooms::hex_of(&m.id),
        "sha256": hex::encode(digest),
        "size": f.size,
        "devices": devices,
        "copies_here": here,
        "receipts_consulted": false,
    }))
    .into_response()
}

/// `POST /v1/files/{id}/rename|move` and `PUT /v1/files/{id}`: a `file:v1`
/// row names its file once; persist 62's room content has no rename or
/// replace form for a file row (an edit of a file row is not defined).
async fn file_revision_not_in_62() -> Response {
    refuse(
        StatusCode::NOT_IMPLEMENTED,
        "files.revision_awaits_persist",
        "Renaming, moving or replacing a file isn't available yet.",
    )
}

// ─── The router ─────────────────────────────────────────────────────────────

pub(crate) fn routes() -> Router<ChatState> {
    use axum::routing::{delete, get, post};
    Router::new()
        .route("/v1/communities", get(list_communities).post(create_community))
        .route("/v1/communities/{community_id}", get(read_community))
        .route("/v1/communities/{community_id}/members", post(invite))
        .route(
            "/v1/communities/{community_id}/invites",
            get(list_invites).post(invite),
        )
        .route(
            "/v1/communities/{community_id}/members/{key_id}",
            delete(remove_member),
        )
        .route("/v1/communities/{community_id}/leave", post(leave_community))
        .route("/v1/communities/{community_id}/moderators", get(read_moderators).post(offer_moderating))
        .route("/v1/communities/{community_id}/moderators/{attestation_id}/accept", post(accept_moderating))
        .route("/v1/communities/{community_id}/moderators/lay-down", post(lay_down))
        .route("/v1/communities/{community_id}/moderators/{attestation_id}/recall", post(recall))
        .route("/v1/communities/{community_id}/election", get(read_election))
        .route("/v1/communities/{community_id}/election/vote", post(vote_for_moderator))
        .route("/v1/communities/{community_id}/election/decline", post(decline_moderating))
        .route("/v1/communities/{community_id}/election/accept", post(accept_election))
        .route("/v1/communities/{community_id}/join", post(join_community))
        .route("/v1/chat", post(start_chat))
        .route(
            "/v1/chat/{community_id}/messages",
            get(list_messages).post(send_message),
        )
        .route(
            "/v1/chat/{community_id}/messages/{attestation_id}/{action}",
            post(revise_message),
        )
        .route("/v1/chat/{community_id}/pending", get(list_pending))
        .route(
            "/v1/chat/{community_id}/pending/{attestation_id}/voice",
            post(voice_pending),
        )
        .route(
            "/v1/chat/{community_id}/files",
            // A file arrives base64 in JSON: the largest the media policy
            // admits (100 MB) is ~134 MB on the wire. Axum's default (2 MB)
            // refused any file over ~1.5 MB before it was read.
            get(list_files).post(upload_file).layer(axum::extract::DefaultBodyLimit::max(UPLOAD_BODY_MAX)),
        )
        .route(
            "/v1/chat/{community_id}/files/{attestation_id}",
            get(download_file),
        )
        // 0.6 rev 17 (#897): the drive, notes and files by row.
        .route("/v1/drive", get(read_drive))
        // 0.7.2: a device off the person's list, and this device's answer.
        .route("/v1/self/devices/{key}/remove", post(crate::device_removal::remove))
        .route("/v1/self/devices", get(crate::device_removal::devices))
        .route("/v1/self/devices/{key}/removal", get(crate::device_removal::removal).delete(crate::device_removal::take_back))
        .route("/v1/self/removal-requests", get(crate::device_removal::requests))
        .route(
            "/v1/self/removal-requests/{request}/acknowledge",
            post(crate::device_removal::acknowledge),
        )
        .route("/v1/self/removal-requests/{request}/object", post(crate::device_removal::object))
        .route("/v1/notes", get(read_notes).post(write_note))
        .route("/v1/notes/{attestation_id}", axum::routing::put(update_note).delete(withdraw_row))
        // As a room's own route: "Just me" takes the same photo (Client, 2026-12-26).
        .route("/v1/files", post(write_file).layer(axum::extract::DefaultBodyLimit::max(UPLOAD_BODY_MAX)))
        .route(
            "/v1/files/{attestation_id}",
            get(read_file_by_row).put(file_revision_not_in_62).delete(withdraw_row),
        )
        .route("/v1/files/{attestation_id}/meta", get(file_meta_by_row))
        .route("/v1/files/{attestation_id}/custody", get(file_custody_by_row))
        .route("/v1/files/{attestation_id}/rename", post(file_revision_not_in_62))
        .route("/v1/files/{attestation_id}/move", post(file_revision_not_in_62))
        .merge(crate::membership_invites::routes())
        .merge(crate::renditions::routes())
}


#[cfg(test)]
mod removal_threshold_tests {
    use super::removal_voices_needed;

    #[test]
    fn a_removal_needs_a_majority_of_the_others_and_never_fewer_than_two() {
        assert_eq!(removal_voices_needed(1), None);
        assert_eq!(removal_voices_needed(2), None, "one other member can never remove");
        assert_eq!(removal_voices_needed(3), Some(2));
        assert_eq!(removal_voices_needed(4), Some(2));
        assert_eq!(removal_voices_needed(5), Some(3));
        assert_eq!(removal_voices_needed(6), Some(3));
    }
}

#[cfg(test)]
mod self_room_tests {
    use super::name_is_reserved;

    #[test]
    fn nobody_names_a_room_self() {
        for n in ["self", "Self", " SELF "] {
            assert!(name_is_reserved(n), "{n:?}");
        }
        for n in ["selfie", "my notes", "chat"] {
            assert!(!name_is_reserved(n), "{n:?}");
        }
    }
}

#[cfg(test)]
mod opened_tests {
    use super::*;
    use crate::connect_requests::{reason, Progress, Record, Stage};

    fn at(stage: Stage, room: Option<&str>) -> Progress {
        let rec: Record = serde_json::from_value(serde_json::json!({
            "request_id": "ab12cd34", "owner": "urn:alice", "key_id": "urn:bob", "stage": stage.as_str(),
            "since_ms": 1, "started_at_ms": 1, "community_id": room,
        }))
        .expect("a record");
        Progress { rec, tries_ended: 0, refusal: None, reply: None, name: None, founded: false }
    }

    fn room(roster: &[&str]) -> RoomView {
        RoomView {
            group: "room-1".into(),
            founding: rooms::row_id([0; 32]),
            name: Some("chat".into()),
            private: true,
            founders: vec!["me".into()],
            consensus_protocol: None,
            roster: roster.iter().map(|r| (*r).to_owned()).collect(),
            founded_at_ms: 1,
            asserted_at_ms: 1,
            of_two: false,
            duty_holders: Default::default(),
        }
    }

    fn said(o: Opened) -> (u16, serde_json::Value) {
        match o {
            Opened::Said(c, v) => (c.as_u16(), v),
            Opened::Refused(r) => (r.status, serde_json::json!({ "reason_id": r.reason })),
            Opened::Stopped(w) => (409, serde_json::json!({ "reason_id": w })),
            Opened::NotYet => (503, serde_json::json!({ "reason_id": "connect.still_preparing" })),
        }
    }

    const OUT: [Stage; 8] = [
        Stage::Preparing,
        Stage::FindingKeys,
        Stage::Sending,
        Stage::HeldForThem,
        Stage::Delivered,
        Stage::Accepted,
        Stage::Declined,
        Stage::Stopped,
    ];

    /// An app from before the flag is never answered 202, a 200 without a
    /// `community_id`, a `request`, or a `state` it does not know: whatever
    /// the request has come to.
    #[test]
    fn without_the_flag_the_answers_are_the_old_ones() {
        for stage in OUT {
            for held in [None, Some("room-1")] {
                for refusal in [None, Some(Refusal::new(503, "chat.store_unavailable", "x"))] {
                    let mut p = at(stage, held);
                    p.tries_ended = u32::from(refusal.is_some());
                    p.refusal = refusal;
                    let r = room(&["me"]);
                    let (code, v) = said(opened(&p, held.map(|_| &r), held.map(|_| "me".to_owned()), false, false));
                    assert_ne!(code, 202, "{stage:?} {v}");
                    assert!(v.get("request").is_none(), "{stage:?} {v}");
                    if code == 200 {
                        assert_eq!(v["community_id"], "room-1", "{stage:?} {v}");
                        assert!(v.get("state").is_none_or(|s| s == "accepted"), "{stage:?} {v}");
                    } else {
                        assert!(held.is_none(), "a room is held and the answer is {code}: {v}");
                        assert!(v["reason_id"].as_str().is_some_and(|r| !r.is_empty()), "{stage:?} {v}");
                    }
                }
            }
        }
    }

    /// The caller's time ran out before the first try did: the room, and the
    /// words that it goes on. A try that found no key says that, as 0.7.6 did.
    #[test]
    fn without_the_flag_a_slow_try_says_it_goes_on() {
        let r = room(&["me"]);
        let mut p = at(Stage::FindingKeys, Some("room-1"));
        let (code, v) = said(opened(&p, Some(&r), Some("me".into()), true, false));
        assert_eq!((code, v["freshly_created"].as_bool()), (200, Some(true)));
        assert!(v["invitation_id"].is_null());
        assert_eq!(v["invitation_refused"]["reason_id"], "connect.still_trying");
        assert_eq!(v["member_key_ids"], serde_json::json!(["me"]));
        p.tries_ended = 1;
        p.refusal = Some(Refusal::new(409, "membership.invitee_has_no_binding_key", "none held"));
        let (_, v) = said(opened(&p, Some(&r), Some("me".into()), true, false));
        assert_eq!(v["invitation_refused"]["reason_id"], "membership.invitee_has_no_binding_key");
        p.rec.envelopes = vec!["e1".into(), "e2".into()];
        let (_, v) = said(opened(&p, Some(&r), Some("me".into()), true, false));
        assert_eq!((v["invitation_id"].as_str(), v["invitation_refused"].is_null()), (Some("e1"), true));
    }

    /// With the flag: the room at once, `invited`, only this person listed, the
    /// request beside it; 202 while there is no room.
    #[test]
    fn with_the_flag_the_request_is_named() {
        let r = room(&["me"]);
        let p = at(Stage::FindingKeys, Some("room-1"));
        let (code, v) = said(opened(&p, Some(&r), Some("me".into()), true, true));
        assert_eq!((code, v["state"].as_str()), (200, Some("invited")));
        assert_eq!(v["member_key_ids"], serde_json::json!(["me"]));
        assert!(v["invitation_refused"].is_null(), "{v}");
        assert_eq!(v["request"]["request_id"], "ab12cd34");
        assert_eq!(v["request"]["stage"], "finding_keys");
        let (code, v) = said(opened(&at(Stage::Preparing, None), None, None, false, true));
        assert_eq!(code, 202);
        assert!(v["community_id"].is_null() && v["request"]["stage"] == "preparing", "{v}");
        let mut stopped = at(Stage::Stopped, None);
        stopped.rec.reason = Some(reason::BLOCKED.into());
        let (code, v) = said(opened(&stopped, None, None, false, true));
        assert_eq!((code, v["reason_id"].as_str()), (409, Some(reason::BLOCKED)));
    }

    /// They asked first: opening the chat accepted their invitation.
    #[test]
    fn an_accepted_invitation_of_theirs_reads_accepted() {
        let mut p = at(Stage::Accepted, Some("room-1"));
        p.reply = Some("r1".into());
        for connect in [false, true] {
            let (code, v) = said(opened(&p, None, None, false, connect));
            assert_eq!((code, v["state"].as_str(), v["reply_id"].as_str()), (200, Some("accepted"), Some("r1")));
            assert_eq!(v.get("request").is_some(), connect);
        }
        // Both in it: a member already, nothing sent.
        p.reply = None;
        let r = room(&["me", "them"]);
        let (_, v) = said(opened(&p, Some(&r), Some("me".into()), false, false));
        assert_eq!((v["already_member"].as_bool(), v["invitation_id"].is_null()), (Some(true), true));
    }
}
