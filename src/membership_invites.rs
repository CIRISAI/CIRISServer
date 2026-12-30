//! **The invitee's inbox (0.6 rev 6).** An invitation and its answer are
//! sealed envelopes (edge's mailbox), never rows: [`crate::rooms`] reads them
//! from the node's inbox with the person's room-binding key. These routes are
//! the person's half: list what arrived, accept or decline (the answer
//! envelope goes back to the inviting voice), and the person's binding key.
//!
//! | route | |
//! |---|---|
//! | `GET /v1/self/invites` | invitations held (0.5 shape; `proposal_id` is the room id) |
//! | `POST /v1/self/invites/{room}/accept` | accept: a private room mints the person's room key |
//! | `POST /v1/self/invites/{room}/decline` | decline |
//! | `GET /v1/self/device-rows` | the signed rows introducing the person's device here; replaces rev 6/7's per-person stand-in for the binding key each device's occurrence row carries |
#![allow(clippy::result_large_err)]

use std::collections::BTreeMap;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};

use crate::auth::gate::CapabilityVerb;
use crate::contacts_chat::{require_owner, require_verb, ChatState};
use crate::rooms::asked::{page, Came, Place, Wanted, WhoMayAsk};
use crate::rooms::Writer;

/// How long an invitation stands, days (the client's default display).
pub const DEFAULT_INVITE_DAYS: i64 = 14;

fn refuse(code: StatusCode, id: &'static str, text: &str, detail: String) -> Response {
    (
        code,
        Json(serde_json::json!({ "error": text, "reason_id": id, "detail": detail })),
    )
        .into_response()
}

/// A founding that names anyone but the founder.
pub(crate) fn founding_member_unsigned(detail: String) -> Response {
    refuse(
        StatusCode::CONFLICT,
        "membership.founding_member_unsigned",
        "A group is founded by you alone. Invite the others once it exists.",
        detail,
    )
}

async fn pen(st: &ChatState, headers: &HeaderMap) -> Result<(crate::contacts_chat::Owner, Writer), Response> {
    let owner = require_owner(st, headers).await?;
    if let Some(r) = require_verb(&owner, CapabilityVerb::ChatAuthor, "membership.delegate_may_not_answer") {
        return Err(r);
    }
    // The person's own pen, or on a device added later (which holds no
    // person key) that device's key as a key of the person: such a device
    // lists and answers the person's invitations too (CIRISServer#976; 0.6.7
    // answered 403 there).
    let w = match crate::communities::person_pen(st, headers, &owner).await {
        Ok(w) => w,
        Err(why) => match st.rooms.seated_device_pen(&owner.key_id).await {
            Ok(Some(w)) => w,
            _ => {
                return Err(refuse(
                    StatusCode::FORBIDDEN,
                    "membership.author_signer_unavailable",
                    "This device can't sign for you right now.",
                    why,
                ))
            }
        },
    };
    Ok((owner, w))
}

fn rfc3339(ms: u64) -> String {
    chrono::DateTime::from_timestamp_millis(i64::try_from(ms).unwrap_or(0))
        .unwrap_or_default()
        .to_rfc3339()
}

/// `GET /v1/self/invites?limit=&before=`: a page of them, the newest arrival
/// first, with their number (`total`) and the cursor of the next page (`next`).
async fn inbox(State(st): State<ChatState>, headers: HeaderMap, Query(q): Query<BTreeMap<String, String>>) -> Response {
    let wanted = match Wanted::of(&q) {
        Ok(w) => w,
        Err(why) => return refuse(StatusCode::BAD_REQUEST, "membership.bad_page", "That page can't be read.", why.to_owned()),
    };
    // A read: it wakes the mail loop, never runs or waits for a mail pass,
    // and opens NO PEN (owner's phone, 2026-12-21: the inbox took 5 to 26 s;
    // the agent's measurement, 12-22: opening the owner's key was about 0.7 s
    // of every read). The mail loop holds the pen and settles a crossed chat
    // of two after its pass.
    let owner = if crate::room_mail::running() {
        let owner = match require_owner(&st, &headers).await {
            Ok(o) => o,
            Err(r) => return r,
        };
        if let Some(r) = require_verb(&owner, CapabilityVerb::ChatAuthor, "membership.delegate_may_not_answer") {
            return r;
        }
        crate::room_mail::wake();
        owner
    } else {
        // No mail loop in this process (a bare engine): the read reads, with
        // the pen it then has to open.
        let (owner, w) = match pen(&st, &headers).await {
            Ok(x) => x,
            Err(r) => return r,
        };
        if let Err(e) = st.rooms.read_mail_if_idle(&w).await {
            tracing::info!(error = %e, "rooms: mail not read");
        }
        crate::communities::settle_pair_races(&st, &owner.key_id, &w).await;
        owner
    };
    // Worked out once for everybody who asks now (`crate::shared_read`).
    st.list_once(&owner, "self/invites", &format!("{wanted:?}"), move |st, owner| async move { invites_held(&st, &owner, wanted).await })
        .await
}

async fn invites_held(st: &ChatState, owner: &crate::contacts_chat::Owner, wanted: Wanted) -> Response {
    let l = match invites_listed(st, owner, wanted).await {
        Ok(l) => l,
        Err(r) => return refuse(StatusCode::SERVICE_UNAVAILABLE, r.reason, "The inbox is not readable.", r.detail),
    };
    Json(serde_json::json!({
        "invitee_key_id": owner.key_id,
        "invites": l.invites,
        "total": l.total,
        "next": l.next,
        "contact_requests": crate::contacts_chat::newest_requests(st, owner).await.unwrap_or_default(),
    }))
    .into_response()
}

/// A page of the invitations.
pub(crate) struct Listed {
    pub(crate) invites: Vec<serde_json::Value>,
    /// How many wait in all.
    pub(crate) total: usize,
    /// The cursor of the next page, where there is one.
    pub(crate) next: Option<String>,
}

/// When it first came here, and which.
pub(crate) fn place_of(i: &crate::rooms::Invitation) -> Place {
    Place { came: Came { ms: i.received_at_ms, n: 0 }, row: crate::rooms::row_of_hex(&i.proposal_row).map_or([0; 32], |r| r.0) }
}

/// The invitations that wait for `owner`, as the inbox shows them.
pub(crate) async fn invites_listed(
    st: &ChatState,
    owner: &crate::contacts_chat::Owner,
    wanted: Wanted,
) -> Result<Listed, crate::rooms::Refusal> {
    // 0.7.8: one that is over is not shown (it was, and could be accepted).
    st.rooms.drop_dead_invitations().await;
    let mut all = st.rooms.invitations().await?;
    // Who takes no requests for now is shown those of their contacts alone.
    if st.rooms.who_may_ask(&owner.key_id).await? == WhoMayAsk::Nobody {
        let mine = st.rooms.contact_ids().await?;
        let mut from_mine = Vec::new();
        for i in all {
            let by_contact = i.inviter_person.as_ref().or(i.pair_with.as_ref()).is_some_and(|p| mine.contains(p));
            if by_contact && st.rooms.inviter_proven_lately(&i).await.told() == Some(true) {
                from_mine.push(i);
            }
        }
        all = from_mine;
    }
    all.sort_unstable_by_key(|i| std::cmp::Reverse(place_of(i)));
    let (held, more) = page(&all, wanted.before, wanted.limit, place_of);
    let next = held.last().filter(|_| more).map(|i| place_of(i).to_string());
    // Which of them can become the chat with their person at all, by the one
    // rule (`rooms::one_chat::may_accept`). Until 0.7.7 this compared the room
    // with the one remembered, so the invitation of somebody who had started
    // over, which IS the way back to them, was marked as overtaken.
    let mut overtaken = std::collections::HashSet::new();
    for i in held {
        let Some(o) = i.pair_with.as_deref() else { continue };
        let Ok(pair) = st.rooms.pair_weighed(&owner.key_id, o).await else { continue };
        if st.rooms.may_accept(&pair, i).await.is_overtaken() {
            overtaken.insert(i.room.clone());
        }
    }
    // When each invitation's proposal closes: the held proposal row's own
    // `expires_at`; when the row is not held, the latest it can be (the
    // proposal lifetime from arrival).
    let mut closes = std::collections::HashMap::new();
    for i in held {
        let at = match st.rooms.proposal_expiry_ms(&i.proposal_row).await {
            Some(ms) => ms,
            None => i.received_at_ms + crate::rooms::PROPOSAL_TTL_MS,
        };
        closes.insert(i.room.clone(), at);
    }
    // The claim is proven first (`RoomsHost::inviter_proven`).
    let mut proven = std::collections::HashMap::new();
    for i in held {
        proven.insert(i.room.clone(), st.rooms.inviter_proven_lately(i).await.told());
    }
    let is_proven = |room: &str| proven.get(room).copied().flatten();
    let invites = held
        .iter()
        .map(|i| {
            serde_json::json!({
                "proposal_id": i.room,
                "group_kind": "community",
                "group_id": i.room,
                "group_name": i.name,
                "is_pair_room": i.pair_with.is_some(),
                // The person's name goes on it only once it is proven to be
                // from them: an app up to 0.7.0 knows nothing of
                // `inviter_proven` and would draw a stranger's claim as an
                // invitation by that person. What it says of itself is in
                // `claims_to_be`, for an app that shows it as a claim.
                "chat_with": i.pair_with.as_ref().filter(|_| is_proven(&i.room) == Some(true)),
                "claims_to_be": i.pair_with.as_ref().or(i.inviter_person.as_ref()),
                // 0.7.9: the person who invites, to a group too, once it is
                // proven to be from them. In a private group
                // `proposer_key_id` is their key in that room alone.
                "inviter_person": i.inviter_person.as_ref().or(i.pair_with.as_ref()).filter(|_| is_proven(&i.room) == Some(true)),
                // `null`: not known yet.
                "inviter_proven": is_proven(&i.room),
                // It cannot become the chat with them: a room of the two won.
                "superseded": is_proven(&i.room) == Some(true) && overtaken.contains(&i.room),
                "private": i.private,
                "role": serde_json::Value::Null,
                "proposer_key_id": i.inviter,
                "proposed_at": rfc3339(i.received_at_ms),
                "expires_at": closes.get(&i.room).copied().map(rfc3339),
                "cursor": place_of(i).to_string(),
            })
        })
        .collect();
    Ok(Listed { invites, total: all.len(), next })
}

async fn answer(st: ChatState, headers: HeaderMap, room: String, accept: bool) -> Response {
    let (_owner, w) = match pen(&st, &headers).await {
        Ok(x) => x,
        // Saying no never waits on a key (CIRISServer#1071: a person can
        // always leave): with no pen the invitation is dropped on this
        // device, unanswered, and ends by its own expiry.
        Err(r) if !accept => {
            // Only the person's own session: never a delegate's.
            match require_owner(&st, &headers).await {
                Ok(o) if require_verb(&o, CapabilityVerb::ChatAuthor, "membership.delegate_may_not_answer").is_none() => {}
                _ => return r,
            }
            return match st.rooms.decline_here(&room).await {
                Ok(true) => Json(serde_json::json!({
                    "state": "declined_here",
                    "proposal_id": room,
                    "reply_id": serde_json::Value::Null,
                    "group_kind": "community",
                    "group_id": room,
                    "awaiting": serde_json::Value::Null,
                }))
                .into_response(),
                _ => r,
            };
        }
        Err(r) => return r,
    };
    if let Err(e) = st.rooms.read_mail(&w).await {
        tracing::info!(error = %e, "rooms: mail not read");
    }
    // CC 3.4 rc24 (CIRISServer#1023): an invitation that claims a refused
    // peer is not accepted, before the person's other devices are asked to
    // yield their copy (it stays held everywhere). `RoomsHost::answer` asks
    // again for every other path that accepts.
    if accept {
        if let Some(r) = crate::peer_block::accept_gate(&st, &room).await {
            return r;
        }
    }
    // One device of the person answers (CC 3.1.3.1): the others yield first.
    if let Some(add) = crate::add_device::current() {
        if let Err(node) = add.claim_invitation_answer(&room).await {
            return refuse(
                StatusCode::CONFLICT,
                "membership.answered_on_another_device",
                "Another of your devices is answering this invitation.",
                node,
            );
        }
    }
    match st.rooms.answer(&w, &room, accept).await {
        Ok(env) => Json(serde_json::json!({
            "state": if accept { "accepted" } else { "declined" },
            "proposal_id": room,
            "reply_id": env,
            "group_kind": "community",
            "group_id": room,
            "awaiting": accept.then_some("the group's widening"),
        }))
        .into_response(),
        Err(r) => refuse(
            StatusCode::from_u16(r.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            r.reason,
            "The invitation could not be answered.",
            r.detail,
        ),
    }
}

async fn accept(State(st): State<ChatState>, headers: HeaderMap, Path(room): Path<String>) -> Response {
    answer(st, headers, room, true).await
}

async fn decline(State(st): State<ChatState>, headers: HeaderMap, Path(room): Path<String>) -> Response {
    answer(st, headers, room, false).await
}

/// `GET /v1/self/device-rows`: the signed rows that introduce the
/// person's device on this node to another node (the person's `key:record`,
/// the device key's `key:record`, and the device occurrence carrying its
/// `room_binding_xwing_pubkey`, both voices). An inviter passes them as
/// `introduction` when its node does not hold the invitee's device yet.
async fn device_rows(State(st): State<ChatState>, headers: HeaderMap) -> Response {
    let (owner, w) = match pen(&st, &headers).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    match st.rooms.device_rows(&w).await {
        Ok(rows) => Json(serde_json::json!({
            "key_id": owner.key_id,
            "rows_hex": rows.iter().map(hex::encode).collect::<Vec<_>>(),
        }))
        .into_response(),
        Err(r) => refuse(StatusCode::SERVICE_UNAVAILABLE, r.reason, "No device rows.", r.detail),
    }
}

/// The inbox routes, merged into the chat router.
pub(crate) fn routes() -> Router<ChatState> {
    use axum::routing::{get, post};
    Router::new()
        .route("/v1/self/invites", get(inbox))
        .route("/v1/self/invites/{proposal_id}/accept", post(accept))
        .route("/v1/self/invites/{proposal_id}/decline", post(decline))
        .route("/v1/self/device-rows", get(device_rows))
}
