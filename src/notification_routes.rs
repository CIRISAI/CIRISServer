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
//! `invitation {room, person, tell}`, both with `waiting`, how many wait, and at
//! most one of each in [`ASKS_EVERY`]: a flood is a number. It says that there is
//! something and where, never what. Rings are on `GET /v1/calls/events`. A stream that
//! breaks loses only the prompt: the lists hold everything.

use std::time::Duration;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::Event as SseEvent;
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use serde_json::json;

use crate::auth::refusal::{refuse_detail, refuse_with};
use crate::contacts_chat::{require_owner, ChatState, Owner};
use crate::notifications::{Event as Came, Settings, What};
use crate::rooms::asked::{Place, Wanted};
use crate::rooms::notify::{moment, Changed, News};
use crate::rooms::wake::Reach;
use crate::wake::{Say, V};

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
                "This device didn't take that setting.",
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
            upkeep(&st);
            Json(shown(&s)).into_response()
        }
        Ok(Changed::Outdated(s)) => refuse_with(
            StatusCode::CONFLICT,
            "notifications.changed_meanwhile",
            "These settings were changed somewhere else in the meantime. They are shown here as they are now.",
            shown(&s),
        ),
        Err(r) => unavailable(r),
    }
}

/// The gateways and the others are told in the background.
fn upkeep(st: &ChatState) {
    let rooms = st.rooms.clone();
    crate::workload::spawn_carried(async move { rooms.waking_upkeep().await });
}

/// How this device is woken: `state`, what each gateway said, which service it is
/// reached by (never the token), and for the app `handles`: whom a wake that it
/// opened is from, and what it does with it.
async fn push_shown(st: &ChatState, owner: &Owner) -> Result<serde_json::Value, crate::rooms::Refusal> {
    let s = st.rooms.notify_settings(&owner.key_id).await?;
    let reach = st.rooms.reach(&owner.key_id).await?;
    let (state, gateways) = st.rooms.waking_now(&owner.key_id).await?;
    let mut handles = Vec::new();
    let mut devices = std::collections::BTreeSet::new();
    if s.on && reach.is_some() {
        for m in st.rooms.my_handles(&owner.key_id, &s).await? {
            let room = st.rooms.shown_as(&m.room).await;
            devices.insert(m.node.clone());
            handles.push(json!({ "handle": m.hash(), "room": room, "person": m.person, "message": m.messages, "call": m.calls }));
        }
    }
    Ok(json!({ "on": s.on, "state": state, "platform": reach.map(|r| r.platform), "gateways": gateways, "devices": devices.len(), "devices_told": st.rooms.told_now(), "handles": handles }))
}

/// `GET /v1/self/notifications/push`.
async fn read_push(State(st): State<ChatState>, headers: HeaderMap) -> Response {
    let owner = match require_owner(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    match push_shown(&st, &owner).await {
        Ok(v) => Json(v).into_response(),
        Err(r) => unavailable(r),
    }
}

/// `PUT /v1/self/notifications/push {platform, token, sandbox?, p256dh?, auth?,
/// vapid?}`: the app hands over how its push service reaches this device, at every
/// start and whenever the service gives it a new token.
async fn set_push(State(st): State<ChatState>, headers: HeaderMap, body: axum::body::Bytes) -> Response {
    let owner = match require_owner(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    // What is wrong with it is said without quoting it: the token is not for the log.
    let read = serde_json::from_slice::<Reach>(&body).map_err(|e| format!("line {} column {}", e.line(), e.column())).and_then(|r| {
        let good = crate::wake::is_an_address(r.platform, &r.token, r.p256dh.as_deref(), r.auth.as_deref());
        if good { Ok(r) } else { Err("the token, or p256dh and auth, do not read as this service's".to_owned()) }
    });
    let reach = match read {
        Ok(r) => r,
        Err(why) => {
            return refuse_detail(StatusCode::BAD_REQUEST, "notifications.not_a_push_address", "That isn't a way to reach this device.", why);
        }
    };
    if let Err(r) = st.rooms.set_reach(&owner.key_id, Some(&reach)).await {
        return unavailable(r);
    }
    tracing::info!(platform = ?reach.platform, sealed = reach.p256dh.is_some(), "notifications: the app handed over how its push service reaches this device");
    st.rooms.waking_upkeep_soon(Duration::from_secs(5)).await;
    read_push(State(st), headers).await
}

/// `DELETE /v1/self/notifications/push`: forget it, here and at the gateways.
async fn drop_push(State(st): State<ChatState>, headers: HeaderMap) -> Response {
    let owner = match require_owner(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    if let Err(r) = st.rooms.set_reach(&owner.key_id, None).await {
        return unavailable(r);
    }
    st.rooms.waking_upkeep_soon(Duration::from_secs(5)).await;
    read_push(State(st), headers).await
}

/// `GET /v1/self/notifications/push/gateways`: who wakes phones, which services
/// each serves, and its key for an app that subscribes at a push service of the
/// open standard (`vapid`).
async fn push_gateways(State(st): State<ChatState>, headers: HeaderMap) -> Response {
    if let Err(r) = require_owner(&st, &headers).await {
        return r;
    }
    let nodes = st.rooms.gateways().await;
    let asked = nodes.into_iter().map(|node| {
        let rooms = st.rooms.clone();
        async move {
            match rooms.say_to_gateway(&node, &Say::Serves { v: V }).await {
                Ok(v) => json!({ "node": node, "platforms": v["platforms"], "vapid": v["vapid"] }),
                Err(why) => json!({ "node": node, "platforms": [], "vapid": null, "why": why }),
            }
        }
    });
    Json(json!({ "gateways": futures_util::future::join_all(asked).await })).into_response()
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

/// The least time between two events of the same kind about somebody asking.
const ASKS_EVERY: Duration = Duration::from_secs(5);

/// The newest that asks for something, and how many wait.
struct Newest {
    place: Place,
    /// Who asks. An invitation claims its person until that is proven, and a
    /// claim is not shown: anybody could put any name on a locked phone.
    person: Option<String>,
    room: Option<String>,
    waiting: usize,
}

/// What a look found: the newest that is shown, and the newest of all that came,
/// shown or not. What came while the person took none is old when they take them
/// again.
type Found = (Option<Newest>, Option<Place>);

/// The contact requests; `Err` where the list does not read now.
async fn newest_request(st: &ChatState, owner: &Owner) -> Result<Found, ()> {
    let came = st.rooms.asked(&owner.key_id).await.map_err(|_| ())?.first().map(|a| a.place);
    let (pending, _) = crate::contacts_chat::requests_split(st, owner).await.map_err(|_| ())?;
    let shown = pending.first().map(|a| Newest { place: a.place, person: Some(a.who.to_string()), room: None, waiting: pending.len() });
    Ok((shown, came))
}

/// The invitations that can still be accepted.
async fn newest_invitation(st: &ChatState, owner: &Owner) -> Result<Found, ()> {
    let came = st.rooms.invitations().await.map_err(|_| ())?.iter().map(crate::membership_invites::place_of).max();
    let few = Wanted { limit: 5, before: None };
    let l = crate::membership_invites::invites_listed(st, owner, few).await.map_err(|_| ())?;
    let text = |e: &serde_json::Value, k: &str| e[k].as_str().map(str::to_owned);
    let shown = l.invites.iter().find(|e| e["superseded"] != json!(true)).and_then(|e| {
        Some(Newest {
            place: text(e, "cursor")?.parse().ok()?,
            person: text(e, "inviter_person"),
            room: text(e, "group_id"),
            waiting: l.total,
        })
    });
    Ok((shown, came))
}

/// One reader of the stream.
struct Reader {
    st: ChatState,
    owner: Owner,
    news: tokio::sync::broadcast::Receiver<News>,
    /// The newest request and the newest invitation looked at.
    told: [Option<Place>; 2],
    /// Whether that was read: until then what is found is old.
    began: [bool; 2],
    /// Not before then is anything told about somebody asking.
    not_before: tokio::time::Instant,
    /// Something came meanwhile.
    owed: bool,
    /// The requests to take a device of the person's off that were looked at;
    /// `None` until they were read once.
    removals: Option<std::collections::BTreeSet<String>>,
    /// What waits for the person's own word, the same way.
    words: Option<std::collections::BTreeSet<String>>,
}

/// **What waits for the person's own word**: an open report in a room of theirs, an
/// offer to moderate, and what an accord holder or the owner of a pipeline's key has
/// to answer. `Err` where the rooms do not read now.
async fn waits_for_word(st: &ChatState, owner: &Owner) -> Result<Vec<crate::rooms::to_sign::Waits>, crate::rooms::Refusal> {
    let mut out = st.rooms.waits_for_word(&owner.key_id).await?;
    match crate::accord_waiting::waiting_for(&st.engine, Some(&owner.key_id), &crate::accord_waiting::holder_keys_of(&owner.key_id)).await {
        Ok(rows) => out.extend(rows.iter().filter_map(|r| {
            Some(crate::rooms::to_sign::Waits { id: r["row"].as_str()?.to_owned(), what: r["kind"].as_str()?.to_owned(), room: None, item: None, until_ms: None })
        })),
        Err(e) => tracing::debug!(error = ?e, "what waits for the owner in the accord does not read now"),
    }
    Ok(out)
}

/// `GET /v1/self/to-sign`: the same as a list, for the app's own page of them.
async fn to_sign(State(st): State<ChatState>, headers: HeaderMap) -> Response {
    let owner = match require_owner(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    match waits_for_word(&st, &owner).await {
        Ok(w) => Json(json!({ "waiting": w })).into_response(),
        Err(e) => refuse_detail(
            StatusCode::SERVICE_UNAVAILABLE,
            "to_sign.not_readable_now",
            "What is waiting for you can't be read right now. Try again.",
            e,
        ),
    }
}

fn event(ty: &str, mut v: serde_json::Value, tell: serde_json::Value) -> SseEvent {
    v["type"] = json!(ty);
    if !tell.is_null() {
        v["tell"] = tell;
    }
    SseEvent::default().event(ty).data(v.to_string())
}

impl Reader {
    /// Look who asks, and say what is new since the last look.
    async fn look(&mut self) -> Vec<SseEvent> {
        let mut out = Vec::new();
        for (n, ty) in ["request", "invitation"].into_iter().enumerate() {
            let found = if n == 0 { newest_request(&self.st, &self.owner).await } else { newest_invitation(&self.st, &self.owner).await };
            let Ok((shown, came)) = found else {
                self.owed = true;
                continue;
            };
            let first = !std::mem::replace(&mut self.began[n], true);
            let before = self.told[n];
            self.told[n] = before.max(came).max(shown.as_ref().map(|a| a.place));
            let Some(a) = shown.filter(|a| !first && before.is_none_or(|t| a.place > t)) else { continue };
            let tell = tell(&self.st, &self.owner.key_id, What::Request, a.person.as_deref(), "", false).await;
            let mut v = json!({ "person": a.person, "waiting": a.waiting });
            if let Some(room) = a.room {
                v["room"] = json!(room);
            }
            out.push(event(ty, v, tell));
        }
        out.extend(self.look_at_removals().await);
        out.extend(self.look_at_words().await);
        out
    }

    /// Something waits for the person's own word: each is said once, by the settings of
    /// a request.
    async fn look_at_words(&mut self) -> Vec<SseEvent> {
        let Ok(now) = waits_for_word(&self.st, &self.owner).await else {
            self.owed = true;
            return Vec::new();
        };
        let Some(before) = self.words.replace(now.iter().map(|w| w.id.clone()).collect()) else { return Vec::new() };
        let waiting = now.len();
        let mut out = Vec::new();
        for w in now.into_iter().filter(|w| !before.contains(&w.id)) {
            let tell = tell(&self.st, &self.owner.key_id, What::Request, None, "", false).await;
            let mut v = json!(w);
            v["waiting"] = json!(waiting);
            out.push(event("to_sign", v, tell));
        }
        out
    }

    /// A device of the person's is to be taken off: said on each of their devices,
    /// on the one it is about above all.
    async fn look_at_removals(&mut self) -> Vec<SseEvent> {
        let Ok(open) = crate::device_removal::open_requests(&self.st, &self.owner.key_id).await else {
            self.owed = true;
            return Vec::new();
        };
        let seen: std::collections::BTreeSet<String> = open.iter().filter_map(|r| r["request"].as_str().map(str::to_owned)).collect();
        let Some(before) = self.removals.replace(seen) else { return Vec::new() };
        let tell = tell(&self.st, &self.owner.key_id, What::Removal, None, "", false).await;
        // What this device asked itself is no news here.
        let new = open.into_iter().filter(|r| r["request"].as_str().is_some_and(|id| !before.contains(id)) && r["asked_here"] != json!(true));
        new.map(|r| event("device_removal", r, tell.clone())).collect()
    }

    /// What is to be said next; none when the node hears nothing any more.
    async fn next(&mut self) -> Option<Vec<SseEvent>> {
        use tokio::sync::broadcast::error::RecvError;
        loop {
            let came = tokio::select! {
                came = self.news.recv() => came,
                () = tokio::time::sleep_until(self.not_before), if self.owed => Ok(News::Asked),
            };
            match came {
                Ok(News::Message { owner, room, person, at_ms, group }) if owner == self.owner.key_id => {
                    // Under the one chat with somebody, whichever room it lies in.
                    let shown = self.st.rooms.shown_as(&room).await;
                    let tell = tell(&self.st, &owner, What::Message, person.as_deref(), &shown, group).await;
                    return Some(vec![event("message", json!({ "room": shown, "person": person, "at_ms": at_ms }), tell)]);
                }
                Ok(News::Message { .. }) => {}
                Ok(News::Waiting) => return Some(vec![event("waiting", json!({ "waiting": self.st.rooms.waiting().await }), serde_json::Value::Null)]),
                Ok(News::Asked) if tokio::time::Instant::now() < self.not_before => self.owed = true,
                Ok(News::Asked) => {
                    self.owed = false;
                    let said = self.look().await;
                    // From when it is said: a look at many takes its time.
                    self.not_before = tokio::time::Instant::now() + ASKS_EVERY;
                    if !said.is_empty() {
                        return Some(said);
                    }
                }
                // More came than this reader took: the lists hold it.
                Err(RecvError::Lagged(_)) => return Some(vec![SseEvent::default().event("resync").data(r#"{"type":"resync"}"#)]),
                Err(RecvError::Closed) => return None,
            }
        }
    }
}

async fn events(State(st): State<ChatState>, headers: HeaderMap) -> Response {
    use axum::response::sse::{KeepAlive, Sse};
    use futures_util::StreamExt;
    let owner = match require_owner(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    // Listened for before what waits is read, so nothing falls between.
    let news = st.rooms.news();
    let mut reader =
        Reader { st, owner, news, told: [None; 2], began: [false; 2], not_before: tokio::time::Instant::now(), owed: false, removals: None, words: None };
    let _ = reader.look().await;
    let live = futures_util::stream::unfold(reader, |mut reader| async move { reader.next().await.map(|said| (futures_util::stream::iter(said), reader)) })
        .flatten()
        .take_until(Box::pin(crate::node_control::stopping()));
    Sse::new(live.map(Ok::<SseEvent, std::convert::Infallible>))
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
        .into_response()
}

/// What a push was about, as the app read it off it.
#[derive(serde::Deserialize)]
struct Woken {
    kind: crate::wake::Kind,
    /// The handle the push named, where it was sealed to the app.
    #[serde(default)]
    handle: Option<String>,
    /// When the push came; now, where the app does not know.
    #[serde(default)]
    at_ms: Option<u64>,
}

async fn waiting_shown(st: &ChatState) -> Response {
    Json(json!({ "waiting": st.rooms.waiting().await })).into_response()
}

/// `POST /v1/self/notifications/woken {kind, handle?, at_ms?}`: a push came. The node
/// fetches at once, and answers what is waiting. For a call nothing is noted: it rings
/// or is over.
async fn woken(State(st): State<ChatState>, headers: HeaderMap, body: axum::body::Bytes) -> Response {
    let owner = match require_owner(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let w: Woken = match serde_json::from_slice(&body) {
        Ok(w) => w,
        Err(e) => return refuse_detail(StatusCode::BAD_REQUEST, "notifications.not_a_wake", "That doesn't say what the notification was about.", e),
    };
    if w.kind == crate::wake::Kind::Message {
        let at = w.at_ms.unwrap_or_else(|| u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0));
        st.rooms.woken(&owner.key_id, w.handle.as_deref(), at).await;
    }
    waiting_shown(&st).await
}

/// `GET /v1/self/notifications/waiting`: messages a push spoke of that are not here.
async fn read_waiting(State(st): State<ChatState>, headers: HeaderMap) -> Response {
    match require_owner(&st, &headers).await {
        Ok(_) => waiting_shown(&st).await,
        Err(r) => r,
    }
}

/// `DELETE /v1/self/notifications/waiting`: the person wants to hear no more of them.
async fn drop_waiting(State(st): State<ChatState>, headers: HeaderMap) -> Response {
    if let Err(r) = require_owner(&st, &headers).await {
        return r;
    }
    st.rooms.forget_waiting();
    waiting_shown(&st).await
}

pub(crate) fn routes() -> Router<ChatState> {
    Router::new()
        .route("/v1/self/notifications", axum::routing::get(read).put(change))
        .route("/v1/self/notifications/events", axum::routing::get(events))
        .route("/v1/self/notifications/push", axum::routing::get(read_push).put(set_push).delete(drop_push))
        .route("/v1/self/notifications/woken", axum::routing::post(woken))
        .route("/v1/self/notifications/waiting", axum::routing::get(read_waiting).delete(drop_waiting))
        .route("/v1/self/notifications/push/gateways", axum::routing::get(push_gateways))
        .route("/v1/self/to-sign", axum::routing::get(to_sign))
}
