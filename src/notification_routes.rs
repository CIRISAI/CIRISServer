//! `GET` and `PUT /v1/self/notifications`: the notification settings of this
//! device ([`crate::notifications`], `FSD/NOTIFICATIONS.md` section 2).
//!
//! `PUT` takes the whole document with the `revision` that was read. Where it
//! changed meanwhile the answer is a 409 with the present one. An unknown field is
//! refused and named: an app newer than this node should not believe it was kept.
//!
//! `GET /v1/self/notifications/events`: the stream of what comes in, each with
//! `tell` (what this device does with it, section 3): `message {room, person,
//! at_ms, tell}`, `request {person, tell}` (somebody asks to be a contact) and
//! `invitation {room, person, tell}`. It says that there is something and where,
//! never what. Rings are on `GET /v1/calls/events`. A stream that
//! breaks loses only the prompt: the lists hold everything.

use std::collections::BTreeMap;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use serde_json::json;

use crate::auth::refusal::{refuse_detail, refuse_with};
use crate::contacts_chat::{require_owner, ChatState, Owner};
use crate::notifications::{Event as Came, Settings, What};
use crate::rooms::notify::{moment, Changed, News};

/// The document, and whether do not disturb is on at this moment.
fn shown(s: &Settings) -> serde_json::Value {
    json!({ "settings": s, "dnd_on": s.dnd_on(moment(s)) })
}

fn unavailable(why: impl std::fmt::Display) -> Response {
    refuse_detail(
        StatusCode::SERVICE_UNAVAILABLE,
        "notifications.store_unavailable",
        "The notification settings can't be read or saved right now. Try again.",
        why,
    )
}

async fn read(State(st): State<ChatState>, headers: HeaderMap) -> Response {
    let owner = match require_owner(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    match st.rooms.notify_settings(&owner.key_id).await {
        Ok(s) => Json(shown(&s)).into_response(),
        Err(r) => unavailable(r),
    }
}

async fn change(State(st): State<ChatState>, headers: HeaderMap, body: axum::body::Bytes) -> Response {
    let owner = match require_owner(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let new = match Settings::parse(&body) {
        Ok(s) => s,
        Err(why) => {
            return refuse_detail(
                StatusCode::BAD_REQUEST,
                "notifications.not_settings",
                "Those notification settings can't be used.",
                why,
            )
        }
    };
    match st.rooms.set_notify_settings(&owner.key_id, new).await {
        Ok(Changed::Kept(s)) => {
            // How many, never who: the log can be sent to somebody.
            tracing::info!(
                revision = s.revision,
                people = s.people.len(),
                rooms = s.rooms.len(),
                "notifications: the settings of this device were changed"
            );
            Json(shown(&s)).into_response()
        }
        Ok(Changed::Outdated(s)) => refuse_with(
            StatusCode::CONFLICT,
            "notifications.changed_meanwhile",
            "The notification settings were changed in another window.",
            shown(&s),
        ),
        Err(r) => unavailable(r),
    }
}

/// What `owner`'s device does with `what`. The settings not read: nothing is
/// said, and the app does what it does without.
async fn tell(st: &ChatState, owner: &str, what: What, person: Option<&str>, room: &str, group: bool) -> serde_json::Value {
    match st.rooms.notify_settings(owner).await {
        Ok(s) => json!(s.decide(Came { what, person, room, group }, moment(&s))),
        Err(e) => {
            tracing::warn!(refusal = %e, "notifications: the settings do not read; it is told without `tell`");
            serde_json::Value::Null
        }
    }
}

/// Somebody asks for something: to be a contact, or to come into a room.
struct Asks {
    ty: &'static str,
    room: Option<String>,
    /// Who asks. An invitation claims its person until that is proven, and a
    /// claim is not shown: anybody could put any name on a locked phone.
    person: Option<String>,
}

/// What waits for `owner`'s answer, each by its own name; none where the lists
/// do not read now.
async fn asks(st: &ChatState, owner: &Owner) -> Option<BTreeMap<String, Asks>> {
    let text = |e: &serde_json::Value, k: &str| e[k].as_str().map(str::to_owned);
    let mut out = BTreeMap::new();
    for e in crate::contacts_chat::contact_requests_of(st, owner).await.ok()? {
        if let Some(row) = text(&e, "grant_attestation_id") {
            out.insert(row, Asks { ty: "request", room: None, person: text(&e, "requester_key_id") });
        }
    }
    for e in crate::membership_invites::invites_listed(st, owner).await.ok()? {
        if e["superseded"] == json!(true) {
            continue;
        }
        // The same invitation sent again keeps the time it first came.
        if let (Some(room), Some(at)) = (text(&e, "group_id"), text(&e, "proposed_at")) {
            out.insert(format!("{room} {at}"), Asks { ty: "invitation", room: Some(room), person: text(&e, "inviter_person") });
        }
    }
    Some(out)
}

async fn events(State(st): State<ChatState>, headers: HeaderMap) -> Response {
    use axum::response::sse::{Event, KeepAlive, Sse};
    use futures_util::StreamExt;
    use tokio::sync::broadcast::error::RecvError;
    let owner = match require_owner(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    // Listened for before what waits is read, so nothing falls between.
    let news = st.rooms.news();
    let known = asks(&st, &owner).await;
    let said = |ty: &str, mut v: serde_json::Value, tell: serde_json::Value| {
        v["type"] = json!(ty);
        if !tell.is_null() {
            v["tell"] = tell;
        }
        Event::default().event(ty).data(v.to_string())
    };
    let live = futures_util::stream::unfold((news, known, st, owner), move |(mut news, mut known, st, owner)| async move {
        let mut out = Vec::new();
        match news.recv().await {
            Ok(News::Message { owner: of, room, person, at_ms, group }) if of == owner.key_id => {
                // Under the one chat with somebody, whichever room it lies in.
                let shown = st.rooms.shown_as(&room).await;
                let tell = tell(&st, &of, What::Message, person.as_deref(), &shown, group).await;
                out.push(said("message", json!({ "room": shown, "person": person, "at_ms": at_ms }), tell));
            }
            Ok(News::Message { .. }) => {}
            Ok(News::Asked) => {
                if let Some(now) = asks(&st, &owner).await {
                    // The first reading that succeeds only says what is old.
                    if let Some(old) = &known {
                        for (_, a) in now.iter().filter(|(k, _)| !old.contains_key(*k)) {
                            let tell = tell(&st, &owner.key_id, What::Request, a.person.as_deref(), "", false).await;
                            let mut v = json!({ "person": a.person });
                            if let Some(room) = &a.room {
                                v["room"] = json!(room);
                            }
                            out.push(said(a.ty, v, tell));
                        }
                    }
                    known = Some(now);
                }
            }
            // More came than this reader took: the lists hold it.
            Err(RecvError::Lagged(_)) => out.push(Event::default().event("resync").data("{}")),
            Err(RecvError::Closed) => return None,
        }
        Some((futures_util::stream::iter(out), (news, known, st, owner)))
    })
    .flatten()
    .take_until(Box::pin(crate::node_control::stopping()));
    Sse::new(live.map(Ok::<Event, std::convert::Infallible>))
        .keep_alive(KeepAlive::new().interval(std::time::Duration::from_secs(15)))
        .into_response()
}

pub(crate) fn routes() -> Router<ChatState> {
    Router::new()
        .route("/v1/self/notifications", axum::routing::get(read).put(change))
        .route("/v1/self/notifications/events", axum::routing::get(events))
}
