//! **Calls in a room, as the member** (CIRISServer#859, 0.5.246; restored at
//! 0.6 rev 7 on edge 47's call wire).
//!
//! The production call surface the client builds against (CIRISClient
//! `FSD/CSD/CSD-134-calls.md`). The routes and their JSON are 0.5.255's; what
//! changed underneath is listed in `FSD/SERVER_0_6_REV7_CALLS.md`.
//!
//! - `POST /v1/chat/{room}/call` `{video?, relay?, alert?}`: join (or open)
//!   the room's call. The opener writes the CALL ROW (`chat:call:v1`, a sealed
//!   content row with `{t: "call", call_id, video, alert}`) and rings the room
//!   ([`crate::call_ring`]). Edge: `CallWire::join` + `publish_track`.
//! - `POST /v1/chat/{room}/call/relay` `{relay}`: `CallWire::set_call_relay`.
//! - `DELETE /v1/chat/{room}/call`: leave (`CallWire::end_call`; a
//!   backgrounded leave is `leave_call(true)` first). Leaving is not a row:
//!   presence is read from the stream bindings (their signed end).
//! - `GET /v1/chat/{room}/call`: is there a call, who is in it.
//! - `WS /v1/chat/{room}/call/frames`: frames both ways in the v1 layout
//!   ([`crate::call_frames`]) as binary messages, and call events as JSON
//!   text. Closing the socket leaves the call. Among the events:
//!   `stranded`: this node has had no link to anyone else in the call for
//!   5 s, and never earlier than 5 s after this node was let into the call
//!   (not counted from the press: [`STRANDED_AFTER_JOIN`]); `stranded_over`: a link to someone
//!   in the call came up after a `stranded`, which no longer holds. A client
//!   that knows neither skips them.
//! - `POST /v1/chat/{room}/call/layers`: what THIS device's app gets of the others'
//!   pictures, which the others' nodes obey (an older node still sends everything, and it
//!   is left out here). `{member, policy}` for one person: `member` is the person, their
//!   room key or one of their devices; `policy` is a size, or `"audio_only"`.
//!   `{members: [{member, policy}], others: policy}` for all the app shows, in one
//!   request: it replaces what was said before, and holds for who comes later. In a call
//!   of more than 16 whose app said nothing, the smallest picture of each is asked for.
//! - `POST|DELETE /v1/chat/{room}/call/share`, `WS …/call/share/frames`: a
//!   second own stream of kind `share`.
//! - `POST /v1/chat/{room}/call/decline`, `GET /v1/calls/ringing`,
//!   `GET /v1/calls/events` (SSE): ringing.
//!
//! Every route is the owner's session, like chat.
//!
//! Edge's call is one per node and is node-addressed; the room's members
//! are voices. [`crate::call_wire::CallBook`] maps one to the other.

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex, Weak};

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;

use ciris_edge::call::auth::{CodecMap, CodecToken, Framing, StreamKind};
use ciris_edge::call::core::CallEvent;
use ciris_edge::call::send::MediaFrame;
use ciris_edge::call::types::{CallId, CodecClass, Layer, LayerPolicy, StreamId};
use ciris_edge::mesh::wire::call::{CallWire, CallWireError, JoinOutcome, JoinSpec, WireEvent};
use ciris_edge::store_port::PeerRef;
use ciris_persist::prelude::Engine;
use ciris_verify_core::cde::Value;

use crate::auth::refusal::refuse_with;
use crate::call_frames::{self, Incoming};
use crate::call_ring::{Alert, From, RingState};
use crate::call_wanted::{Streams, Wanted, Wishes};
use crate::contacts_chat::ChatState;
use crate::rooms::{RoomsHost, Writer};
use crate::video_limits::Show;

/// The capability word the client's Call action waits for (`chat:call`).
pub const FEATURE: &str = "chat:call";
/// The capability word for ringing and the opener's alert choice.
pub const FEATURE_RING: &str = "chat:call:ring";
/// The call row's dimension (persist: a call row is a plain `chat:*`
/// content row).
/// The capability word for 0.7.2's calls: each device rings and joins by
/// itself (a person's second device can be in the call), the media keys come
/// from the call's own group, and the call socket carries `member_waits`,
/// `member_must_update`, `member_in_other_call`, `start_a_new_call`,
/// `first_sound`, `attendee_device_joined|left` and `call_ended` with
/// `not_let_in | removed | lost | not_started | backgrounded`.
pub const FEATURE_DEVICES: &str = "chat:call:devices";
pub const CALL_DIMENSION: &str = "chat:call:v1";

/// **A call holds at most four people** (Eric 2026-11-25; edge 45.2.0's
/// av_mesh matrix; edge 47 states no other size). Counted in people: in a
/// private room, voices.
pub const CALL_MAX_PEOPLE: usize = 4;
/// Video is allowed in a call of at most this many people (Eric 2026-12-27;
/// Edge 47.10.0), and between more than two only where the app of every device
/// in it says that it does that (`JoinBody::video_people`). With an older
/// device among them pictures get lost between the new ones too.
pub const VIDEO_MAX_PEOPLE: usize = 4;
/// `most`, or what a measuring run asks for with `CIRIS_TEST_CALL_PEOPLE` (2 to
/// 16, Edge's own limit). Only in a `test-anchor` build, which no release is: a
/// released node always goes by `most`.
#[must_use]
pub fn most_people(most: usize) -> usize {
    #[cfg(feature = "test-anchor")]
    {
        static ASKED: std::sync::OnceLock<Option<usize>> = std::sync::OnceLock::new();
        let asked = *ASKED.get_or_init(|| {
            let n = std::env::var("CIRIS_TEST_CALL_PEOPLE").ok()?.parse().ok().filter(|n| (2..=16).contains(n));
            tracing::warn!(people = ?n, "call: TEST BUILD, the size of a call is set by CIRIS_TEST_CALL_PEOPLE");
            n
        });
        if let Some(n) = asked {
            return n;
        }
    }
    most
}
/// How long a device in the call may leave that unsaid before the pictures of
/// the others stop: its word comes a moment after it joins, and an app does not
/// start a shared screen again by itself.
const VIDEO_WORD_WAIT: std::time::Duration = std::time::Duration::from_secs(5);
/// Why a call has no video. The first is the word an app before 0.8.2 knows and
/// goes by; the second is the reason.
const VIDEO_NOT_NOW: &str = "call.video_two_people_only";
/// An app in the call has not said with how many people it does video: it is an
/// older one.
const VIDEO_ALL_MUST_UPDATE: &str = "call.video_all_must_update";
/// All have said it, and one of the devices does it with fewer people than are
/// in the call.
const VIDEO_DEVICE_LIMIT: &str = "call.video_device_limit";
/// How long after its own join a node checks that it did not make the call
/// too big.
pub const CALL_FULL_WINDOW: std::time::Duration = std::time::Duration::from_secs(30);
/// How long after the socket opens, with no `ready`, `connecting` is sent again.
pub const CONNECTING_AGAIN_AFTER: std::time::Duration = std::time::Duration::from_secs(20);

/// How long a frames socket stays after the node has said its last word on
/// it (`call_ended` or `call_full`, then a Close frame), for the client to
/// answer the Close. After it the node ends the socket itself.
pub const SOCKET_CLOSE_GRACE: std::time::Duration = std::time::Duration::from_secs(2);
/// The most one-off notices kept for a client that is not reading.
const MAX_WAITING: usize = 256;
/// Whether a member node relays others' call streams when its client did not say.
pub const RELAY_DEFAULT_MEMBER: bool = true;
/// A phone build: no relay unless the client says so.
pub const PHONE: bool = cfg!(any(target_os = "android", target_os = "ios"));

/// The relay choice for a join with no `relay`.
#[must_use]
pub const fn relay_default(phone: bool) -> bool {
    !phone && RELAY_DEFAULT_MEMBER
}

/// What an app that reads only the number is told where there is no limit: more
/// than any encoder makes, and within every app's kind of number.
const NO_LIMIT_BPS: u64 = 1_000_000_000;

/// The line's word to the app's encoder. A call begins without a limit and
/// without this message; Edge says `u64::MAX` (47.9.0) once a limit is gone.
fn target_bitrate(bps: u64) -> serde_json::Value {
    json!({ "type": "target_bitrate", "bps": bps.min(NO_LIMIT_BPS), "limited": bps != u64::MAX })
}

/// In a call of how many people there may be video, where all apps in it do it
/// with `said` people.
#[must_use]
pub fn video_max_people(said: usize) -> usize {
    said.clamp(crate::video_limits::VIDEO_PEOPLE_UNSAID, most_people(VIDEO_MAX_PEOPLE))
}

/// Whether there may be video among `people` people here at `now`, and in a call
/// of how many at most. `own`: with how many this app does it, if it has said
/// so. `others`: the least any of the others has said, and whether all have; they
/// have [`VIDEO_WORD_WAIT`] to say it, which `since` keeps. What is said counts at
/// once: a number too small needs no waiting for the rest.
fn video_among(
    people: usize,
    own: Option<usize>,
    others: (usize, bool),
    since: &mut Option<std::time::Instant>,
    now: std::time::Instant,
) -> VideoNow {
    use crate::video_limits::VIDEO_PEOPLE_UNSAID;
    let (least, all) = others;
    let said = video_max_people(own.unwrap_or(VIDEO_PEOPLE_UNSAID).min(least));
    let silent = !all && people > VIDEO_PEOPLE_UNSAID;
    let silent = if silent {
        now.duration_since(*since.get_or_insert(now)) >= VIDEO_WORD_WAIT
    } else {
        *since = None;
        false
    };
    if silent {
        return VideoNow { ok: false, people, most: VIDEO_PEOPLE_UNSAID, cause: VIDEO_ALL_MUST_UPDATE };
    }
    let cause = if own.is_none() { VIDEO_ALL_MUST_UPDATE } else { VIDEO_DEVICE_LIMIT };
    VideoNow { ok: people <= said, people, most: said, cause }
}

/// Whether there may be video in a call now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct VideoNow {
    ok: bool,
    /// How many people are in the call.
    people: usize,
    /// With how many there may be video.
    most: usize,
    /// Why not with more ([`VIDEO_ALL_MUST_UPDATE`], [`VIDEO_DEVICE_LIMIT`]).
    cause: &'static str,
}

/// Whether a call of `people` (this device's person included) is within
/// [`CALL_MAX_PEOPLE`].
#[must_use]
pub fn call_has_room(people: usize) -> bool {
    people <= most_people(CALL_MAX_PEOPLE)
}

/// The `call_ended` a node sends before it leaves a call it made too big.
#[must_use]
pub fn call_full_json(people: usize) -> serde_json::Value {
    json!({ "type": "call_ended", "ended": "call_full", "reason_id": "call.full",
            "max_people": most_people(CALL_MAX_PEOPLE), "people": people })
}

/// The server's own end for a call that rang with nobody joining.
#[must_use]
pub fn no_answer_ended_json() -> serde_json::Value {
    json!({ "type": "call_ended", "ended": "no_answer", "reason_id": "call.no_answer" })
}

fn lock<T>(m: &StdMutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

// ─── The call's events, buffered so none is lost to a slow client ────────────

/// A JSON event for the socket; `key` names what it is a state OF (a later
/// event of the same key replaces an unread earlier one).
struct Ev {
    key: Option<String>,
    v: serde_json::Value,
}

#[derive(Default)]
struct EventBox {
    waiting: StdMutex<std::collections::VecDeque<Ev>>,
    arrived: tokio::sync::Notify,
    closed: AtomicBool,
}

impl EventBox {
    fn put(&self, key: Option<String>, v: serde_json::Value) {
        let mut q = lock(&self.waiting);
        match &key {
            Some(_) => q.retain(|w| w.key != key),
            None => {
                if q.iter().filter(|w| w.key.is_none()).count() >= MAX_WAITING {
                    if let Some(i) = q.iter().position(|w| w.key.is_none()) {
                        q.remove(i);
                    }
                }
            }
        }
        q.push_back(Ev { key, v });
        drop(q);
        self.arrived.notify_one();
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.arrived.notify_one();
    }

    async fn next(&self) -> Option<serde_json::Value> {
        loop {
            let closed = self.closed.load(Ordering::Acquire);
            if let Some(e) = lock(&self.waiting).pop_front() {
                return Some(e.v);
            }
            if closed {
                return None;
            }
            self.arrived.notified().await;
        }
    }
}

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0)
}

// ─── One joined call ─────────────────────────────────────────────────────────

/// This node's call in one room.
pub struct Joined {
    room: String,
    call_id: [u8; 32],
    video: bool,
    alert: Alert,
    me: From,
    /// This node's key id.
    node: String,
    opened: bool,
    /// What a rejoin needs (#955: this node leaves the call it opened and
    /// answers the other's): the owner's pen in the room and the relay choice.
    pen: Writer,
    relay: bool,
    call_row: std::sync::OnceLock<String>,
    own_stream: StdMutex<Option<StreamId>>,
    publish_pending: AtomicBool,
    share: StdMutex<Option<StreamId>>,
    events: EventBox,
    socket_open: AtomicBool,
    /// What the app wants of the others.
    wishes: StdMutex<Wishes>,
    /// stream → (publisher node, kind).
    streams: StdMutex<Streams>,
    /// The members this node has a link to now (edge `Reach`).
    linked: StdMutex<Vec<String>>,
    /// The members' devices edge was last told for this call.
    told: StdMutex<BTreeSet<String>>,
    /// Who has joined, as this node knows it (nodes).
    attendees: StdMutex<BTreeSet<String>>,
    /// Nodes whose last track ended with a leave. A media link to one can
    /// outlive or follow the leave, so a link alone does not bring it back.
    left: StdMutex<BTreeSet<String>>,
    /// Nodes whose link was lost while they were in the call: still
    /// attendees; told `attendee_joined {back: true}` when a leg returns.
    lost: StdMutex<BTreeSet<String>>,
    /// Attendees nothing has shown to be in the call yet.
    unproven: StdMutex<crate::call_present::Unproven>,
    video_ok: AtomicBool,
    full: AtomicUsize,
    ring_notices: StdMutex<Vec<serde_json::Value>>,
    ended: StdMutex<Option<(&'static str, &'static str)>>,
    waiting: StdMutex<Option<&'static str>>,
    bitrate: StdMutex<Option<u64>>,
    /// What the app may send, said as one message ([`crate::video_limits`]).
    limits: StdMutex<crate::video_limits::VideoLimits>,
    /// With how many people this device's app does video; `None`: not said.
    video_people: StdMutex<Option<usize>>,
    /// Since when the others' words do not reach for video in this call.
    video_word_since: StdMutex<Option<std::time::Instant>>,
    /// What this device's app can show (`None`: it has not said) and since when,
    /// and the nodes that were told this newest word.
    shows: StdMutex<((u64, Option<Vec<Show>>), BTreeSet<String>)>,
    /// Which of the others run an older node ([`crate::call_older`]).
    older: StdMutex<crate::call_older::Older>,
    /// Edge's `mesh_media_refused_not_on_roster` count when this call was
    /// joined: a rise is a media link refused at open because its peer is not
    /// on the call's roster (edge reads persist's `room_member`).
    media_refused_at_join: u64,
    /// This call's field log (`ciris_field` lines, src/field_log.rs).
    field: StdMutex<crate::field_log::CallLog>,
    /// A member answered this call (its `end {answered}`, or its leg read as
    /// the answer). A call somebody answered does not give way to the
    /// room's other live call.
    answered: AtomicBool,
    /// The device that said so last, by its room key.
    answered_by: StdMutex<Option<String>>,
    /// Joined from the room's call row and still asking who is in it
    /// ([`Calls::join`]): until a member answers, nobody is known to be in it.
    probing: AtomicBool,
    /// While this node waits to be let in: the best other call it heard of, and
    /// whether somebody said that they are in this one since it last asked.
    instead: StdMutex<Option<crate::call_ring::Instead>>,
    /// The devices that said they are not in this call, and when the first did.
    not_in: StdMutex<(Option<std::time::Instant>, BTreeSet<String>)>,
    inside: AtomicBool,
    /// What the socket was told about being stranded ([`stranded_step`]).
    stranded: StdMutex<StrandedState>,
    /// This device answered a ring for the call: somebody was in it.
    rung: bool,
    /// It waited, and is in the call's group now, by somebody in it or by its own
    /// place there from before.
    in_group: AtomicBool,
    /// The last sign of anybody else in this call: they joined, answered, or a leg
    /// to them came up. Kept over a "Rejoin".
    heard: StdMutex<std::time::Instant>,
}

impl Joined {
    /// The other members this node has a link to now.
    #[must_use]
    pub fn others_linked(&self) -> Vec<String> {
        lock(&self.linked)
            .iter()
            .filter(|n| **n != self.node)
            .cloned()
            .collect()
    }

    /// The call's id.
    #[must_use]
    pub fn call_id(&self) -> [u8; 32] {
        self.call_id
    }

    /// This node's own media stream, once published.
    #[must_use]
    pub fn own_stream(&self) -> Option<StreamId> {
        *lock(&self.own_stream)
    }

    /// How the opener alerted the room.
    #[must_use]
    pub fn alert(&self) -> Alert {
        self.alert
    }

    /// Whether this node opened the call (else it joined a live one).
    #[must_use]
    pub fn opened(&self) -> bool {
        self.opened
    }

    /// Whether the call was joined with video.
    #[must_use]
    pub fn video(&self) -> bool {
        self.video
    }

    /// This node's voice in the room's call, and its key.
    pub(crate) fn me(&self) -> &From {
        &self.me
    }

    /// A member answered this call.
    pub(crate) fn mark_answered(&self) {
        self.answered.store(true, Ordering::Release);
    }

    fn heard_somebody(&self) {
        *lock(&self.heard) = std::time::Instant::now();
    }

    /// A member said that they are in this call, from the device with the room key
    /// `key`.
    pub(crate) fn answered_from(&self, key: &str) {
        lock(&self.not_in).1.remove(key);
        *lock(&self.answered_by) = Some(key.to_owned());
        self.mark_answered();
    }

    /// Whether a member answered this call.
    #[must_use]
    pub fn was_answered(&self) -> bool {
        self.answered.load(Ordering::Acquire)
    }

    /// The other devices in this call, by node.
    fn other_devices(&self) -> BTreeSet<String> {
        lock(&self.attendees).iter().filter(|n| **n != self.node).cloned().collect()
    }

    /// Those of them that are in the call, as far as anything shows it.
    fn devices_in_it(&self) -> BTreeSet<String> {
        let now = std::time::Instant::now();
        let mut d = self.other_devices();
        let u = lock(&self.unproven);
        d.retain(|n| u.counts(n, now));
        d
    }

    fn those_proven(&self, of: &BTreeSet<String>) -> BTreeSet<String> {
        let u = lock(&self.unproven);
        of.iter().filter(|n| u.proven(n)).cloned().collect()
    }

    /// `node` said, in a word about this call, that it is in it.
    pub(crate) fn said_it_is_in(&self, node: &str) {
        lock(&self.unproven).said(node);
        self.heard_somebody();
    }

    /// Those of them that are there now. One whose link has been gone for
    /// seconds (a flat battery says no goodbye) stays an attendee and may come
    /// back, but what it can show, and that it is one more, holds nobody back
    /// meanwhile.
    ///
    /// Whoever answered and has no leg yet is among them, unlike in
    /// [`Self::others_present`]: on two slow phones the call's key took 25 to 40 s
    /// to the one who had answered. The opener pressed "Rejoin" meanwhile, the call
    /// counted as empty, a new one was opened, and each showed the other as being in
    /// another call, four times over (field 2026-12-28).
    pub(crate) fn devices_here(&self) -> BTreeSet<String> {
        let lost = lock(&self.lost).clone();
        self.other_devices().into_iter().filter(|n| !lost.contains(n)).collect()
    }

    pub(crate) fn room(&self) -> &str {
        &self.room
    }

    /// The app says what it can show: everybody hears it again.
    fn app_shows(&self, shows: Vec<Show>, now_ms: u64) {
        let mut s = lock(&self.shows);
        let at = now_ms.max(s.0 .0 + 1);
        *s = ((at, Some(shows)), BTreeSet::new());
    }

    /// The other devices that have not heard what this one can show; `None`:
    /// all have.
    pub(crate) fn shows_untold(&self) -> Option<BTreeSet<String>> {
        let others = self.other_devices();
        let s = lock(&self.shows);
        let left: BTreeSet<String> = others.difference(&s.1).cloned().collect();
        (!left.is_empty()).then_some(left)
    }

    /// The word for `node`, once: it counts as told from here on.
    pub(crate) fn shows_for(&self, node: &str) -> Option<(u64, Option<Vec<Show>>)> {
        if !self.other_devices().contains(node) {
            return None;
        }
        let mut s = lock(&self.shows);
        let word = s.0.clone();
        s.1.insert(node.to_owned()).then_some(word)
    }

    /// It was not sent, or `node` was away: it is to hear it (again).
    pub(crate) fn shows_not_told(&self, node: &str) {
        lock(&self.shows).1.remove(node);
    }

    /// What the app may send has changed, perhaps: it hears of it when it has.
    pub(crate) fn limits_changed(&self, change: impl FnOnce(&mut crate::video_limits::VideoLimits)) {
        let news = {
            let mut l = lock(&self.limits);
            l.others(self.devices_here());
            change(&mut l);
            l.news()
        };
        if let Some(v) = news {
            tracing::info!(target: "ciris_field", room = %crate::field_log::short(&self.room), limits = %v, "call video limits");
            self.events.put(Some("video_limits".into()), v);
        }
    }

    /// This device has no key of the call yet: nobody has let it in.
    pub(crate) fn not_let_in(&self) -> bool {
        lock(&self.waiting).is_some()
    }

    /// With how many people this device's app does video, if it has said it.
    pub(crate) fn app_video_people(&self) -> Option<usize> {
        *lock(&self.video_people)
    }

    /// The app says it in a call it is in already; true: it is another number
    /// than before, and everybody is to hear it.
    fn app_does_video_with(&self, people: usize, now_ms: u64) -> bool {
        if lock(&self.video_people).replace(people) == Some(people) {
            return false;
        }
        let mut s = lock(&self.shows);
        s.0 .0 = now_ms.max(s.0 .0 + 1);
        s.1.clear();
        true
    }

    /// How this device stands in its call, for the choice between two calls of
    /// the room: only one it was let into counts ([`crate::which_call`]).
    pub(crate) fn here(&self) -> crate::which_call::Here {
        if self.not_let_in() || self.unconfirmed() {
            return crate::which_call::Here::Waiting;
        }
        crate::which_call::Here::In { alone: self.others_linked().is_empty() && self.attendees().len() <= 1 }
    }

    /// Keep the better of the other calls heard of; true: this is the first.
    pub(crate) fn instead_of_it(&self, other: crate::call_ring::Instead) -> bool {
        let mut i = lock(&self.instead);
        let first = i.is_none();
        if i.as_ref().is_none_or(|had| other.to < had.to) {
            *i = Some(other);
        }
        first
    }
    /// The watch is over: the other call, if there is one.
    pub(crate) fn no_other(&self) -> Option<crate::call_ring::Instead> {
        lock(&self.instead).take()
    }
    /// Somebody says that they are in this call.
    pub(crate) fn heard_inside(&self) {
        self.inside.store(true, Ordering::Release);
    }
    pub(crate) fn take_inside(&self) -> bool {
        self.inside.swap(false, Ordering::AcqRel)
    }

    /// A device (by its room key) said that it is not in this call: any more, where
    /// it had said that it is.
    pub(crate) fn said_not_in(&self, key: &str) {
        let mut by = lock(&self.answered_by);
        if by.as_deref() == Some(key) {
            *by = None;
            self.answered.store(false, Ordering::Release);
        }
        drop(by);
        let mut n = lock(&self.not_in);
        n.0.get_or_insert_with(std::time::Instant::now);
        n.1.insert(key.to_owned());
    }
    /// Whether nobody is in this call, by what the `others` said: all of them
    /// that they are not, or some and then nobody the contrary for
    /// [`NOT_IN_SETTLES`] (a device that is off says nothing).
    fn nobody_in_it(&self, others: &BTreeSet<String>, own: &BTreeSet<String>) -> bool {
        let n = lock(&self.not_in);
        nobody_in_it(&n.1, others, own, n.0.map(|t| t.elapsed()))
    }

    /// Whether `node` was in this call and has left it.
    pub(crate) fn has_left(&self, node: &str) -> bool {
        lock(&self.left).contains(node)
    }

    /// Whether each of `who` said that it is not in this call.
    fn all_said_no(&self, who: &BTreeSet<String>) -> bool {
        !who.is_empty() && who.is_subset(&lock(&self.not_in).1)
    }

    /// Joined from the room's row, and nobody said yet that they are in it.
    pub(crate) fn unconfirmed(&self) -> bool {
        self.probing.load(Ordering::Acquire) && !self.was_answered()
    }

    /// The other members in this call now, as far as this node can tell: a
    /// leg to their node is up (edge `Reach`) AND they are attendees (an
    /// attendee's signed leave takes it off before its leg drops).
    #[must_use]
    pub fn others_present(&self) -> Vec<String> {
        let att = lock(&self.attendees);
        self.others_linked().into_iter().filter(|n| att.contains(n)).collect()
    }

    /// The pen and the join body this node joined with.
    pub(crate) fn rejoin_terms(&self) -> (Writer, JoinBody) {
        (
            self.pen.clone(),
            JoinBody {
                video: self.video,
                relay: Some(self.relay),
                alert: None,
                shows: lock(&self.shows).0 .1.as_ref().map(|s| s.iter().map(|s| json!({ "codec": s.codec, "max_height": s.max_height })).collect()),
                video_people: self.app_video_people(),
            },
        )
    }

    /// Tell the call's socket that this call gave way to another in the room
    /// (`why`: `both_called`, `rung` or `live_call`, see
    /// [`Calls::give_way`]).
    pub(crate) fn replaced_by(&self, other: &[u8; 32], why: &str) {
        self.events.put(
            None,
            json!({ "type": "call_replaced", "call_id": hex::encode(other), "why": why }),
        );
    }

    /// The call row this node wrote when it opened the call.
    #[must_use]
    pub fn call_row(&self) -> Option<String> {
        self.call_row.get().cloned()
    }

    /// Who has joined, as this node knows it (nodes).
    #[must_use]
    pub fn attendees(&self) -> Vec<String> {
        lock(&self.attendees).iter().cloned().collect()
    }

    /// Ask edge for what the app wants of each stream, where that changed.
    fn ask_for_streams(&self, wire: &CallWire) {
        let (streams, people) = (lock(&self.streams).clone(), lock(&self.attendees).len());
        lock(&self.wishes).ask(&streams, people, |s, cap| match wire.subscribe_track(s, cap) {
            Ok(()) => true,
            Err(e) => {
                tracing::info!(room = %self.room, error = %e, "call: a stream is not asked for as the app wants it");
                false
            }
        });
    }
}

/// A call refusal: status, stable id, words, detail.
#[derive(Debug, Clone)]
pub struct CallRefusal {
    pub status: u16,
    pub reason: &'static str,
    pub says: &'static str,
    pub detail: String,
}

impl std::fmt::Display for CallRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({}): {}", self.reason, self.status, self.detail)
    }
}

fn refusal(status: u16, reason: &'static str, says: &'static str, detail: impl Into<String>) -> CallRefusal {
    CallRefusal {
        status,
        reason,
        says,
        detail: detail.into(),
    }
}

impl CallRefusal {
    fn response(&self) -> Response {
        refuse_with(
            StatusCode::from_u16(self.status).unwrap_or(StatusCode::SERVICE_UNAVAILABLE),
            self.reason,
            self.says,
            json!({ "detail": self.detail }),
        )
    }
}

/// A call refusal from edge's call wire, in words.
fn refuse_wire(e: &CallWireError) -> CallRefusal {
    let d = format!("{e} ({})", e.token());
    match e {
        CallWireError::NotAMember => refusal(
            403,
            "call.not_a_member",
            "You're not a member of this room yet, so you can't join its call.",
            d,
        ),
        CallWireError::Refused(t) if *t == "call_refused_shaped_only" => refusal(
            403,
            "call.shaped_only",
            "Calls aren't available while this device is set to \"Always hide when I talk\".",
            d,
        ),
        // This device has no seat in the room's groups at edge (yet): its
        // room key is not told, or the room does not seat it.
        CallWireError::Refused(t) if *t == ciris_edge::mesh::wire::call::token::ROOM_HAS_NO_KEY => refusal(
            503,
            "call.no_room_key",
            "This device doesn't have the room's key yet, so it can't start the call.",
            d,
        ),
        CallWireError::Refused(t) if *t == ciris_edge::mesh::wire::call::token::NO_GROUPS => refusal(
            503,
            "call.plumbing",
            "Calls aren't available on this device right now.",
            d,
        ),
        CallWireError::Refused(_) => refusal(
            403,
            "call.anonymous_mode",
            "Calls aren't available while this device is anonymous.",
            d,
        ),
        CallWireError::AlreadyInACall => refusal(
            409,
            "call.already_in_a_call",
            "This device is already in a call in another room.",
            d,
        ),
        CallWireError::NoCall => refusal(409, "call.ended", "That call has already ended.", d),
        _ => refusal(
            503,
            "call.plumbing",
            "Calls aren't available on this device right now.",
            d,
        ),
    }
}

/// What a join asks for.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct JoinBody {
    #[serde(default)]
    pub video: bool,
    #[serde(default)]
    pub relay: Option<bool>,
    #[serde(default)]
    pub alert: Option<String>,
    /// What the app can show, `[{codec, max_height}]` ([`crate::video_limits`]).
    #[serde(default)]
    pub shows: Option<serde_json::Value>,
    /// In a call of how many people the app does video: it shows that many at
    /// once and goes by `target_bps`. Unsaid: between two.
    #[serde(default)]
    pub video_people: Option<usize>,
}

/// The calls of the node this process serves, and the runtime they run on
/// (0.6 rev 20: `node_lifecycle::enter_background` leaves them).
type LiveCalls = Option<(Weak<Calls>, Option<tokio::runtime::Handle>)>;
static LIVE_CALLS: std::sync::RwLock<LiveCalls> = std::sync::RwLock::new(None);

/// Leave this node's live calls as `backgrounded`, waiting at most `deadline`.
/// Blocking: the host's lifecycle callback is not async. The work runs on the
/// calls' own runtime; the caller waits on a channel, never with `block_on`.
/// `0` when no call is live, no runtime is known, or the deadline passed.
#[must_use]
/// How many calls this device has joined right now, for a host deciding
/// whether to sleep (`ciris_server.calls_joined()`). 0 when no node serves
/// calls in this process. Reads a map; never waits on the runtime.
#[must_use]
pub fn calls_joined_now() -> usize {
    let live = LIVE_CALLS
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let Some((weak, _)) = live else { return 0 };
    // Joined, plus joins in flight: between the accept and the join landing
    // the room is not in the map yet, and a host that slept then would drop
    // the call it was asked to keep (Eric, 2026-12-13: calls keep the
    // session alive).
    weak.upgrade()
        .map_or(0, |calls| lock(&calls.joined).len() + calls.joining.load(Ordering::SeqCst))
}

/// How many incoming rings are live on this device right now (heard and not
/// answered, declined or gone stale), for a host deciding whether to sleep
/// (`ciris_server.calls_ringing()`). 0 when no node serves calls in this
/// process. Reads a map; never waits on the runtime.
#[must_use]
pub fn calls_ringing_now() -> usize {
    let live = LIVE_CALLS
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let Some((weak, _)) = live else { return 0 };
    weak.upgrade().map_or(0, |calls| calls.ring.live_count())
}

pub fn leave_all_backgrounded_blocking(deadline: std::time::Duration) -> usize {
    let live = LIVE_CALLS
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let Some((weak, Some(rt))) = live else { return 0 };
    let Some(calls) = weak.upgrade() else { return 0 };
    if lock(&calls.joined).is_empty() {
        return 0;
    }
    let (tx, rx) = std::sync::mpsc::channel();
    rt.spawn(async move {
        let _ = tx.send(calls.leave_all_backgrounded().await);
    });
    rx.recv_timeout(deadline).unwrap_or(0)
}

// ─── The node's calls ────────────────────────────────────────────────────────

/// This node's calls: the joined call (edge holds one per node), ringing,
/// and the book of who is who.
pub struct Calls {
    me_weak: Weak<Calls>,
    pub(crate) engine: Arc<Engine>,
    pub(crate) rooms: RoomsHost,
    pub(crate) node: String,
    joined: StdMutex<HashMap<String, Arc<Joined>>>,
    /// Joins in flight: accepted for work and not yet in `joined` (or
    /// failed). A host that sleeps in that window would drop the call.
    joining: std::sync::atomic::AtomicUsize,
    /// Give-ways in flight, by room (CIRISServer#1082).
    pub(crate) give_ways: GiveWays,
    /// The rooms this node is joining a call in at this moment, or opening one:
    /// it takes up to a second or so, and [`Self::current`] says nothing yet.
    pub(crate) joining_in: GiveWays,
    pub(crate) ring: RingState,
    pump: AtomicBool,
    /// The call this node left last in a room with others in it.
    left_in: StdMutex<HashMap<String, LeftIn>>,
    /// The call the person here hung up last in a room with nobody in it, as far as
    /// this node knew ([`Calls::somebody_had_answered`]).
    left_alone: StdMutex<HashMap<String, LeftIn>>,
}

/// A call this node left while others were in it ([`Joined::devices_here`]).
#[derive(Clone, Debug)]
struct LeftIn {
    call_id: [u8; 32],
    at: std::time::Instant,
    others: BTreeSet<String>,
    /// The call's row, where this node opened it.
    row: Option<String>,
    /// A leg to one of them was up: they were let in, and not on the way in.
    linked: bool,
    /// The last sign of any of them ([`Joined::heard`]).
    heard: std::time::Instant,
}

/// Whoever joins again this soon after leaving is coming back ("Rejoin" leaves
/// and joins at once): into the same call, and without asking first who is in it.
/// The asking has [`ROW_JOIN_PROBE`], and between two slow phones a word takes 6
/// to 25 s, so the one who was there never answered in time. Later than this the
/// others may have left without this node hearing of it, and they are asked.
const COMING_BACK: std::time::Duration = std::time::Duration::from_secs(20);
/// And only this long after the last sign of any of them: edge gives whoever is on
/// the way in 60 s at most. Without it, a "Rejoin" pressed again and again would
/// lead back every time into a call that everybody has left.
const HEARD_WITHIN: std::time::Duration = std::time::Duration::from_secs(60);

/// By what a device came into its call ([`Calls::join_once`]).
enum JoinedBy {
    /// It rang here, or this device opened the call.
    Ring,
    /// The room's call row, with no ring heard: the room key that signed it (the
    /// opener's device), and the row's time.
    Row(String, u64),
    /// It had just left it; `linked`: with a leg to somebody.
    /// `with`: the devices that were in it when it left.
    Return { linked: bool, with: BTreeSet<String> },
}

impl LeftIn {
    /// Whether a join `now` is a coming back.
    fn still(&self, now: std::time::Instant, over: bool) -> bool {
        !over && now.saturating_duration_since(self.at) <= COMING_BACK && now.saturating_duration_since(self.heard) <= HEARD_WITHIN
    }
}

/// Counts one join in flight for as long as it lives.
struct Joining<'a>(&'a std::sync::atomic::AtomicUsize);

impl<'a> Joining<'a> {
    fn begin(n: &'a std::sync::atomic::AtomicUsize) -> Self {
        n.fetch_add(1, Ordering::SeqCst);
        Self(n)
    }
}

impl Drop for Joining<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The give-ways in flight, by room ([`Calls::give_way`]: leave this node's
/// call, then join the other). Between the leave and the join the node is in
/// no call of the room, for 155 to 560 ms in the harness records
/// (CIRISServer#1082). A join answered in that moment named the call that
/// gave way, and a frames socket opened in it was refused `call.not_joined`;
/// the app reads that refusal as the end of the call and leaves the new one.
/// Both now wait the give-way out ([`call_after_give_way`]).
#[derive(Default)]
pub(crate) struct GiveWays(StdMutex<HashMap<String, usize>>);

/// One give-way in flight in a room, for as long as it lives.
pub(crate) struct GiveWay<'a> {
    ways: &'a GiveWays,
    room: String,
}

impl GiveWays {
    /// A give-way starts in `room`. It is through when the guard drops.
    pub(crate) fn begin(&self, room: &str) -> GiveWay<'_> {
        *lock(&self.0).entry(room.to_owned()).or_insert(0) += 1;
        GiveWay { ways: self, room: room.to_owned() }
    }

    /// Whether a give-way is in flight in `room`.
    pub(crate) fn in_flight(&self, room: &str) -> bool {
        lock(&self.0).get(room).is_some_and(|n| *n > 0)
    }

    /// Wait until no give-way is in flight in `room`, at most `bound`.
    /// Whether it is through (false: the bound ran out first).
    pub(crate) async fn through(&self, room: &str, bound: std::time::Duration) -> bool {
        let until = tokio::time::Instant::now() + bound;
        loop {
            if !self.in_flight(room) {
                return true;
            }
            if tokio::time::Instant::now() >= until {
                return false;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }
}

impl Drop for GiveWay<'_> {
    fn drop(&mut self) {
        let mut m = lock(&self.ways.0);
        if let Some(n) = m.get_mut(&self.room) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                m.remove(&self.room);
            }
        }
    }
}

/// How long after this node's join completes (it was let into the call's
/// group) a `Stranded` that edge raised before then is put on the socket, if
/// no leg to another attendee came up meanwhile. It stands in for edge's own
/// clock (`STRANDED_AFTER_MS`, 5 s), which runs from the press and not from
/// the join: a join let in after 5 s raised `Stranded` in a call that then
/// worked (field 2026-12-22: let in after 6.8 s; the app's "Rejoin" line
/// never cleared). Until edge measures from the join, the node does.
pub const STRANDED_AFTER_JOIN: std::time::Duration =
    std::time::Duration::from_millis(ciris_edge::call::core::STRANDED_AFTER_MS);

/// What one join told its socket about being stranded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StrandedState {
    /// When the join began (for the logs).
    pub(crate) begun: std::time::Instant,
    /// When the join completed (let into the call's group); `None` before.
    pub(crate) complete_at: Option<std::time::Instant>,
    /// A `Stranded` edge raised before the join completed, held: when.
    pub(crate) held_at: Option<std::time::Instant>,
    /// A `stranded` went out since the last `stranded_over`.
    pub(crate) sent: bool,
    /// The join's one wait task is running ([`stranded_wait`]).
    pub(crate) ticking: bool,
    /// Somebody is on the way in and no leg was ever up in this stay: until then
    /// nothing is lost ([`FIRST_LEG_WITHIN`]).
    pub(crate) first_leg_by: Option<std::time::Instant>,
    /// A leg to somebody was up.
    pub(crate) linked_once: bool,
}

/// How long somebody who joined the call has to be let in and to get a leg before
/// the lack of one counts as a lost connection. Edge counts its 5 s from the
/// moment they are named; on two busy phones the call's key alone took 25 to 40 s
/// to the one who answered, and the opener was told after 1.6 s that the
/// connection was lost (field 2026-12-28).
pub const FIRST_LEG_WITHIN: std::time::Duration = std::time::Duration::from_secs(40);

impl StrandedState {
    pub(crate) fn new(begun: std::time::Instant) -> Self {
        Self { begun, complete_at: None, held_at: None, sent: false, ticking: false, first_leg_by: None, linked_once: false }
    }

    /// The earliest moment a `stranded` may go out; `None` while the join is not
    /// complete.
    fn earliest(&self) -> Option<std::time::Instant> {
        let c = self.complete_at? + STRANDED_AFTER_JOIN;
        Some(self.first_leg_by.filter(|_| !self.linked_once).map_or(c, |f| f.max(c)))
    }

    /// How long the join had waited to be let in, at `now` or at completion.
    pub(crate) fn waited_ms(&self, now: std::time::Instant) -> u64 {
        let until = self.complete_at.unwrap_or(now);
        u64::try_from(until.saturating_duration_since(self.begun).as_millis()).unwrap_or(u64::MAX)
    }
}

/// What reaches the stranded rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StrandedInput {
    /// Edge raised `CallEvent::Stranded`.
    Stranded,
    /// This node was let into the call's group (`WireEvent::Started`, or a
    /// join that started at once).
    JoinComplete,
    /// A leg to another attendee came up (`CallEvent::LegUp`).
    LegUp,
    /// The join's one wait ([`STRANDED_AFTER_JOIN`]) is over.
    Tick,
    /// Somebody else joined the call and has no leg yet.
    Coming,
}

/// What the stranded rule says to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StrandedSay {
    Nothing,
    /// The `Stranded` is held: the join is not complete.
    Held,
    /// The held `Stranded` is dropped: a leg came up.
    DroppedHeld,
    /// Put `stranded` on the socket (`held`: one that was held).
    Stranded { held: bool },
    /// Put `stranded_over` on the socket.
    StrandedOver,
}

/// The stranded rule of one join: the node never says `stranded` earlier than
/// [`STRANDED_AFTER_JOIN`] after it was let in. `leg_up`: a leg to another
/// attendee is up now. A `Stranded` before the join completes, or less than
/// [`STRANDED_AFTER_JOIN`] after it, is held until completion plus
/// [`STRANDED_AFTER_JOIN`], and is then dropped if a leg came up and sent if
/// not (edge's clock runs from the press: let in at 4.5 s, edge raised it at
/// 5.0 s and the leg came at 5.2 s). One that comes later is sent at once. A
/// leg coming up after a sent `stranded` takes it back (`stranded_over`), and
/// only then. While somebody who joined has never had a leg, nor anybody else in
/// this stay, it is held for [`FIRST_LEG_WITHIN`] from when they joined.
pub(crate) fn stranded_step(
    s: &mut StrandedState,
    input: StrandedInput,
    leg_up: bool,
    now: std::time::Instant,
) -> StrandedSay {
    match input {
        StrandedInput::Stranded => {
            let early = s.earliest().is_none_or(|e| now < e);
            if early {
                s.held_at.get_or_insert(now);
                StrandedSay::Held
            } else {
                s.sent = true;
                StrandedSay::Stranded { held: false }
            }
        }
        StrandedInput::JoinComplete => {
            if s.complete_at.is_some() {
                return StrandedSay::Nothing;
            }
            s.complete_at = Some(now);
            if s.held_at.is_some() && leg_up {
                s.held_at = None;
                StrandedSay::DroppedHeld
            } else {
                StrandedSay::Nothing
            }
        }
        StrandedInput::Coming => {
            if !s.linked_once {
                s.first_leg_by = Some(now + FIRST_LEG_WITHIN);
            }
            StrandedSay::Nothing
        }
        StrandedInput::LegUp => {
            s.linked_once = true;
            if s.held_at.take().is_some() {
                StrandedSay::DroppedHeld
            } else if std::mem::take(&mut s.sent) {
                StrandedSay::StrandedOver
            } else {
                StrandedSay::Nothing
            }
        }
        StrandedInput::Tick => match (std::mem::take(&mut s.ticking), s.held_at, s.complete_at) {
            (_, Some(_), Some(_)) if leg_up => {
                s.held_at = None;
                StrandedSay::DroppedHeld
            }
            (_, Some(_), Some(_)) if s.earliest().is_some_and(|e| now >= e) => {
                s.held_at = None;
                s.sent = true;
                StrandedSay::Stranded { held: true }
            }
            _ => StrandedSay::Nothing,
        },
    }
}

/// Whether the join's wait task is to start now, and for how long: a
/// `stranded` is held, the join is complete, and no wait task runs. At most
/// one task per join at a time; it ends with a `Tick`.
pub(crate) fn stranded_wait(s: &mut StrandedState, now: std::time::Instant) -> Option<std::time::Duration> {
    let earliest = s.earliest()?;
    if s.held_at.is_none() || s.ticking {
        return None;
    }
    s.ticking = true;
    Some(earliest.saturating_duration_since(now))
}

/// What a join answers once a give-way in flight in its room is through
/// (CIRISServer#1082).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JoinAnswer {
    /// The call the join answered for is the node's call: as joined.
    AsJoined,
    /// The node is in another call now (the joined one gave way): that one.
    TheCallNow,
    /// The joined call gave way and the node is in no call: the other call
    /// could not be joined.
    GaveWayAndLost,
}

/// [`JoinAnswer`] for a join that answered for call `joined` (hex), when
/// the node's call in the room is now `now`, and `gave_way` says whether a
/// give-way was in flight when the join answered. No call and no give-way:
/// the person left while the join answered, and the answer stands.
#[must_use]
pub(crate) fn join_answer(joined: Option<&str>, now: Option<&[u8; 32]>, gave_way: bool) -> JoinAnswer {
    match now {
        Some(id) if joined != Some(hex::encode(id).as_str()) => JoinAnswer::TheCallNow,
        Some(_) => JoinAnswer::AsJoined,
        None if gave_way => JoinAnswer::GaveWayAndLost,
        None => JoinAnswer::AsJoined,
    }
}

/// The room's call once a give-way in flight there is through (at most
/// `bound`): what a join answers and what a frames socket opens on. With
/// none in flight, the room's call now. `current` reads the room's call.
pub(crate) async fn call_after_give_way<T>(
    ways: &GiveWays,
    room: &str,
    bound: std::time::Duration,
    current: impl Fn() -> Option<T>,
) -> Option<T> {
    if !ways.through(room, bound).await {
        tracing::info!(room, "call: a give-way did not finish in time; answering with the room's call as it is");
    }
    current()
}

impl Calls {
    /// The calls of the node `rooms` serves. Starts the ring receiver.
    #[must_use]
    pub fn new(rooms: RoomsHost) -> Arc<Self> {
        let node = rooms
            .mesh_runtime()
            .map(|m| m.key_id().to_owned())
            .or_else(|| crate::node_key::wire_identity().map(str::to_owned))
            .unwrap_or_default();
        let c = Arc::new_cyclic(|w| Self {
            me_weak: w.clone(),
            engine: Arc::clone(&rooms.engine),
            rooms,
            node,
            joined: StdMutex::new(HashMap::new()),
            joining: std::sync::atomic::AtomicUsize::new(0),
            give_ways: GiveWays::default(),
            joining_in: GiveWays::default(),
            ring: RingState::default(),
            pump: AtomicBool::new(false),
            left_in: StdMutex::default(),
            left_alone: StdMutex::default(),
        });
        // 0.6 rev 20: the host's `enter_background` leaves these calls
        // (`leave_all_backgrounded_blocking`). The latest node's calls win.
        *LIVE_CALLS.write().unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((Arc::downgrade(&c), tokio::runtime::Handle::try_current().ok()));
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<([u8; 32], Vec<u8>)>();
        c.rooms.set_ring_sink(tx);
        let weak = Arc::downgrade(&c);
        if let Ok(h) = tokio::runtime::Handle::try_current() {
            h.spawn(async move {
                while let Some((rcpt, bytes)) = rx.recv().await {
                    let Some(c) = weak.upgrade() else { return };
                    c.on_envelope(rcpt, &bytes).await;
                }
            });
        }
        c
    }

    pub(crate) fn self_arc(&self) -> Option<Arc<Self>> {
        self.me_weak.upgrade()
    }

    /// This node's key id.
    #[must_use]
    pub fn node(&self) -> &str {
        &self.node
    }

    pub(crate) fn mesh(&self) -> Option<Arc<crate::mesh_runtime::MeshRuntime>> {
        self.rooms.mesh_runtime()
    }

    pub(crate) fn book(&self) -> Option<Arc<crate::call_wire::CallBook>> {
        self.mesh().map(|m| m.call_book())
    }

    async fn wire(&self) -> Option<CallWire> {
        let m = self.mesh()?;
        let g = m.handle().await;
        g.as_ref()?.call().cloned()
    }

    /// Edge's call-wire counters on this node: the wire's own and the running
    /// call's (driver, core, pipelines; edge 80bab6d9 `call_counters`). Empty
    /// when no mesh runs. A diagnostic read.
    pub async fn call_counters(&self) -> std::collections::BTreeMap<String, u64> {
        let Some(w) = self.wire().await else {
            return std::collections::BTreeMap::new();
        };
        let mut all: std::collections::BTreeMap<String, u64> =
            w.counts().into_iter().map(|(k, v)| (k.to_string(), v)).collect();
        for (k, v) in w.call_counters() {
            all.insert(format!("call.{k}"), v);
        }
        all
    }

    /// What Edge measures of the running call: each link to a member, each stream,
    /// the line and the pacer's budget, beside the counters. The links and streams
    /// are of the last whole second. `None` when no mesh runs.
    pub async fn numbers(&self) -> Option<serde_json::Value> {
        let w = self.wire().await?;
        let egress = self.mesh()?.handle().await.as_ref().and_then(|h| h.egress()).map(|r| *r.borrow());
        Some(json!({
            "legs": w.call_leg_stats().iter().map(leg_json).collect::<Vec<_>>(),
            "streams": w.call_stream_stats().iter().map(stream_json).collect::<Vec<_>>(),
            "line": w.line().map(|l| json!({
                "queue_ms": l.queue_ms, "now_ms": l.now_ms, "lost_per_1000": l.lost,
                "through_bps": l.through_bps, "silent": l.silent, "limited": l.limited,
            })),
            "egress": egress.map(|e| json!({
                "at_ms": e.at_ms, "rate_bps": e.rate_bps, "floor_bps": e.floor_bps, "media_bps": e.media_bps,
                "backlog_ms": e.backlog_ms, "delivered_bps": e.delivered_bps, "stall": e.stall,
                "classes": ["control", "audio", "video", "bulk", "blob"],
                "queued": e.queued, "sent": e.sent, "stale": e.stale, "overflow": e.overflow,
            })),
            "counters": self.call_counters().await,
            "mesh": self.mesh().map(|m| m.metrics_totals()),
        }))
    }

    /// This node's call in `room`.
    #[must_use]
    pub fn current(&self, room: &str) -> Option<Arc<Joined>> {
        lock(&self.joined).get(room).cloned()
    }

    /// The rooms this device has a call joined in, sorted.
    #[must_use]
    pub fn joined_rooms(&self) -> Vec<String> {
        let mut rooms: Vec<String> = lock(&self.joined).keys().cloned().collect();
        rooms.sort();
        rooms
    }

    /// Take this node's call in `room` off the joined list. The call is over
    /// for this node ([`mark_call_over`]: pressing call later starts a new
    /// one) unless it left others in it ([`left_call_is_over`]): then a later
    /// "call" in the room rejoins it through its call row.
    fn forget(&self, room: &str, why: &str) -> Option<Arc<Joined>> {
        let j = lock(&self.joined).remove(room);
        if let Some(j) = &j {
            // The room list says whether a room's call is joined here.
            crate::shared_read::changed();
            let others = j.devices_here();
            let now = std::time::Instant::now();
            lock(&self.left_alone).remove(room);
            if left_call_is_over(why, !others.is_empty()) {
                mark_call_over(j.call_id);
                if why == "left" {
                    let left = LeftIn { call_id: j.call_id, at: now, others, row: j.call_row(), linked: false, heard: now };
                    lock(&self.left_alone).insert(room.to_owned(), left);
                }
            } else {
                let up = !j.others_present().is_empty();
                let left = LeftIn {
                    call_id: j.call_id,
                    at: now,
                    others: others.clone(),
                    row: j.call_row(),
                    linked: up || lock(&j.stranded).linked_once,
                    heard: if up { now } else { *lock(&j.heard) },
                };
                lock(&self.left_in).insert(room.to_owned(), left);
                tracing::info!(room, why, others = others.len(), "call: left a call others are still in; pressing call rejoins it");
            }
        }
        j
    }

    /// The device `node` says that it is in the call `call_id`. True: that is the one
    /// the person here has just hung up as empty, and they had answered it already.
    /// On two slow phones the answer took seconds, and whoever hung up meanwhile and
    /// pressed call again opened a second call beside the one the other sat in: each
    /// saw the other in another call (field 2026-12-28). It is not over, then, and
    /// pressing call leads back into it.
    pub(crate) fn somebody_had_answered(&self, room: &str, call_id: [u8; 32], node: &str) -> bool {
        let now = std::time::Instant::now();
        let left = lock(&self.left_alone).get(room).filter(|l| l.call_id == call_id && now.saturating_duration_since(l.at) <= COMING_BACK).cloned();
        let Some(mut l) = left else { return false };
        l.others.insert(node.to_owned());
        l.heard = now;
        mark_call_on(call_id);
        tracing::info!(room, left_ms = l.at.elapsed().as_millis() as u64, "call: somebody had answered the call this device has just left; pressing call leads back into it");
        lock(&self.left_in).insert(room.to_owned(), l);
        true
    }

    /// The ring events of this node (`call_ringing`, `call_ring_ended`, …).
    #[must_use]
    pub fn ring_events(&self) -> tokio::sync::broadcast::Receiver<serde_json::Value> {
        self.ring.subscribe()
    }

    /// The rooms a call rings in on this node now.
    pub(crate) fn ringing_rooms(&self) -> std::collections::BTreeSet<String> {
        let live = self.ring.live();
        live.get("ringing")
            .and_then(|l| l.as_array())
            .map(|l| l.iter().filter_map(|e| e.get("room").and_then(|r| r.as_str()).map(str::to_owned)).collect())
            .unwrap_or_default()
    }

    /// A ring shown under the one chat's id (0.7.8), its own room beside it:
    /// a call can ring out of an older room of the two.
    async fn under_the_chat(&self, v: &mut serde_json::Value) {
        let Some(room) = v.get("room").and_then(|r| r.as_str()).map(str::to_owned) else { return };
        // Who rings: read from the rows held here where this device never
        // exchanged a binding with them.
        self.rooms.know_the_people_in(&room).await;
        self.name_people(&room, v);
        let shown = self.rooms.shown_as(&room).await;
        if shown != room {
            v["own_room"] = json!(room);
            v["room"] = json!(shown);
        }
    }

    /// Say with a ring or a notice what this device does with it (`tell`,
    /// `FSD/NOTIFICATIONS.md` section 3). Called after [`Self::under_the_chat`]:
    /// the person is named and the room is the one shown. Where the settings
    /// cannot be read nothing is said, and the app does what it does without.
    async fn tell(&self, owner: &str, v: &mut serde_json::Value) {
        use crate::notifications::{Event, What};
        let quietly = match v["type"].as_str() {
            Some("call_ringing") => false,
            Some("call_notice") => true,
            _ => return,
        };
        let Some(shown) = v["room"].as_str().map(str::to_owned) else { return };
        let own_room = v["own_room"].as_str().unwrap_or(&shown).to_owned();
        let settings = match self.rooms.notify_settings(owner).await {
            Ok(s) => s,
            Err(e) => return tracing::warn!(refusal = %e, "notifications: the settings do not read; the ring goes out without `tell`"),
        };
        let group = matches!(self.rooms.view(&own_room).await, Ok(Some(r)) if r.roster.len() > 2);
        let again = v["call_id"].as_str().and_then(|c| <[u8; 32]>::try_from(hex::decode(c).ok()?).ok()).is_some_and(|c| {
            lock(&self.ring.rang).again(&c, &|room, voice| self.rooms.person_behind(room, voice))
        });
        let person = v["by"]["person"].as_str().map(str::to_owned);
        let event = Event { what: What::Call { again, quietly }, person: person.as_deref(), room: &shown, group };
        let tell = settings.decide(event, crate::rooms::notify::moment(&settings));
        v["tell"] = json!(tell);
    }

    /// [`Self::ringing_now`] as `owner`'s app is told it.
    pub(crate) async fn ringing_shown(&self, owner: &str) -> serde_json::Value {
        let mut v = self.ringing_now();
        if let Some(list) = v.get_mut("ringing").and_then(|l| l.as_array_mut()) {
            for e in list {
                self.under_the_chat(e).await;
                self.tell(owner, e).await;
            }
        }
        v
    }

    /// The rings live on this node now.
    #[must_use]
    pub fn ringing_now(&self) -> serde_json::Value {
        let mut v = self.ring.live();
        if let Some(list) = v.get_mut("ringing").and_then(|l| l.as_array_mut()) {
            for e in list {
                self.name_ring(e);
            }
        }
        v
    }

    /// [`Self::name_people`] for a ring event or entry, by the room it names.
    pub(crate) fn name_ring(&self, v: &mut serde_json::Value) {
        if let Some(room) = v.get("room").and_then(|r| r.as_str()).map(str::to_owned) {
            self.name_people(&room, v);
        }
    }

    /// Queue a ringing notice for this node's call socket in `room`.
    pub fn notify_caller(&self, room: &str, v: serde_json::Value) {
        if let Some(j) = self.current(room) {
            j.events.put(None, v.clone());
            lock(&j.ring_notices).push(v);
        }
    }

    /// The person's voice in `room`, with its key: who this node is in the
    /// room's call.
    async fn me_in(&self, room: &str, person: &Writer) -> Result<(crate::rooms::RoomView, From), CallRefusal> {
        let view = self
            .rooms
            .view(room)
            .await
            .map_err(|e| refusal(503, "call.plumbing", "Calls aren't available on this device right now.", e.to_string()))?
            .ok_or_else(|| refusal(404, "call.room_not_found", "That room isn't on this device.", room.to_owned()))?;
        if !view.private {
            return Err(refusal(
                409,
                "call_room_has_no_key",
                "Calls in public rooms wait on moderation.",
                "public-room calls wait on moderation, CIRISConstitution#245",
            ));
        }
        let (voice, kem) = self
            .rooms
            .voice_kem(&view, person.iss())
            .await
            .ok_or_else(|| {
                refusal(
                    403,
                    "call.not_a_member",
                    "You're not a member of this room yet, so you can't join its call.",
                    "no room key of this person is held here for the room",
                )
            })?;
        if !view.roster.contains(&voice) {
            return Err(refusal(
                403,
                "call.not_a_member",
                "You're not a member of this room yet, so you can't join its call.",
                format!(
                    "this person's room key {voice} is not on the room's roster as persist seats it \
                     (seats::group_view)"
                ),
            ));
        }
        let key = self.rooms.call_seat(room, person.iss()).await.map(|s| s.key);
        Ok((
            view,
            From { voice, key, kem },
        ))
    }

    /// Bring the call book in line with `room`: every device whose room key
    /// the room seats now and whose node its in-room owner binding names
    /// (held by every member) is on it, the person's own other devices too;
    /// whoever the room seats no more is taken off. This node's own entry is
    /// [`Self::join_once`]'s to make. Answers the nodes taken off.
    async fn seat_room(&self, book: &crate::call_wire::CallBook, room: &str) -> Vec<String> {
        // Not read is not empty: nobody is taken off then.
        let keys = match self.rooms.seated_keys(room).await {
            Ok(k) => k,
            Err(e) => {
                tracing::info!(room, refusal = %e, "call: who the room seats does not read now; the roster stays as it was");
                return Vec::new();
            }
        };
        self.seat_devices(book, room, &keys).await;
        book.retain(room, |s| keys.contains(&(s.voice.clone(), s.key.clone())))
    }

    /// The devices of the voices and keys the room seats, as far as they are known
    /// here, into the book.
    async fn seat_devices(&self, book: &crate::call_wire::CallBook, room: &str, keys: &BTreeSet<(String, String)>) {
        let voices: BTreeSet<String> = keys.iter().map(|(voice, _)| voice.clone()).collect();
        for at in crate::room_binding::nodes_in_room_by(&self.engine, room, &voices).await {
            if at.node != self.node && keys.contains(&(at.voice.clone(), at.key.clone())) {
                book.seat(room, &at.node, &at.voice, &at.key);
            }
        }
    }

    /// The node of the device that sent a ring message, by the room's own
    /// rows: the message names a room key, and only that key's in-room owner
    /// binding names its node. A sender that names no key (an app before
    /// 0.7.2) is read as its person's first device known here.
    pub(crate) async fn node_of(&self, room: &str, from: &From) -> Option<String> {
        let book = self.book()?;
        self.seat_room(&book, room).await;
        match &from.key {
            Some(k) => book.node_of_key(room, &from.voice, k),
            None => book.nodes_of(room, &from.voice).into_iter().next(),
        }
    }

    /// Tell edge who the room seats now.
    async fn tell_roster(&self, book: &crate::call_wire::CallBook, room: &str, j: &Joined, wire: &CallWire) {
        let roster = crate::call_wire::roster(&self.engine, book, room).await;
        let nodes = crate::call_wire::devices_of(&roster);
        match wire.call_roster_changed(roster) {
            Ok(_) => *lock(&j.told) = nodes,
            Err(e) => tracing::info!(room, error = %e, "call: roster change not taken"),
        }
    }

    /// Rows came in: where a call runs and a member's DEVICE is known now that was
    /// not when edge was last told, it is told again. Somebody is let into a room
    /// by a row that names their voice, and the row that names their device can
    /// come later: until 0.7.9 the call then never heard of it, and who joined it
    /// from there was not heard by this member (Edge, 2026-12-24).
    pub(crate) async fn a_device_may_have_come(&self) {
        let Some(book) = self.book() else { return };
        for room in self.joined_rooms() {
            let Some(j) = self.current(&room) else { continue };
            // Only taken in here: whoever is no member any more is taken off by
            // `roster_may_have_changed`, which also says that they left.
            let Ok(keys) = self.rooms.seated_keys(&room).await else { continue };
            self.seat_devices(&book, &room, &keys).await;
            let nodes = crate::call_wire::devices_of(&crate::call_wire::roster(&self.engine, &book, &room).await);
            if nodes.is_subset(&lock(&j.told)) {
                continue;
            }
            let Some(wire) = self.wire().await else { return };
            tracing::info!(room, devices = nodes.len(), "call: a member's device is known now; the call is told");
            self.tell_roster(&book, &room, &j, &wire).await;
        }
    }

    /// The room's members, or the keys of one of them, changed since the call
    /// was joined: read who is seated now and tell edge the roster. Whoever
    /// was taken off the room leaves the call here.
    pub(crate) async fn roster_may_have_changed(&self, room: &str) {
        let Some(j) = self.current(room) else { return };
        let Some(book) = self.book() else { return };
        let voices: HashMap<String, String> = book.seats(room).0.into_iter().map(|(n, s)| (n, s.voice)).collect();
        let gone = self.seat_room(&book, room).await;
        let Some(wire) = self.wire().await else { return };
        self.tell_roster(&book, room, &j, &wire).await;
        let was_in: Vec<String> = {
            let mut att = lock(&j.attendees);
            gone.into_iter().filter(|n| att.remove(n)).collect()
        };
        if was_in.is_empty() {
            return;
        }
        self.tell_attendees(room, &j, &wire);
        for n in was_in {
            let voice = voices.get(&n).cloned();
            tracing::info!(room, left = %n, "call: an attendee is no member of the room any more");
            j.events.put(
                Some(format!("att:{n}")),
                json!({ "type": self.left_type(room, &j, &n, voice.as_deref()), "member": voice, "node": n, "left": "removed" }),
            );
        }
    }

    fn tell_attendees(&self, room: &str, j: &Arc<Joined>, wire: &CallWire) {
        let att: Vec<PeerRef> = j.attendees().iter().map(|n| PeerRef::new(n)).collect();
        if let Err(e) = wire.set_call_attendees(att) {
            tracing::info!(room, error = %e, "call: attendees not taken");
        }
        // A call that became large, or small again, is taken another way.
        j.ask_for_streams(wire);
        // Somebody came or went: what everybody can show may be another now,
        // and one who came hears what this device can. One who left and comes
        // back hears it again.
        let here = j.other_devices();
        lock(&j.shows).1.retain(|n| here.contains(n));
        j.limits_changed(|_| ());
        self.look_for_older(j, |_| ());
        self.say_what_this_shows(j);
    }

    /// Something was heard of the others' nodes: the app is told of each that is
    /// an older one, and of each that turns out not to be ([`crate::call_older`]).
    pub(crate) fn look_for_older(&self, j: &Arc<Joined>, change: impl FnOnce(&mut crate::call_older::Older)) {
        let all_new = lock(&j.limits).large();
        let news = {
            let mut o = lock(&j.older);
            change(&mut o);
            o.news(&j.other_devices(), all_new, std::time::Instant::now())
        };
        for (node, older) in news {
            tracing::info!(target: "ciris_field", room = %crate::field_log::short(&j.room), %node, older, "call: a device in it runs an older node");
            j.events.put(
                Some(format!("older:{node}")),
                json!({ "type": "member_older", "member": self.voice_of(&j.room, &node), "node": node, "older": older, "what": crate::call_older::WHAT }),
            );
        }
    }

    /// The app of this device says what it can show in the call it is in, as
    /// `[{codec, max_height}]`; false: that was no list.
    pub fn app_shows_now(&self, j: &Arc<Joined>, said: &serde_json::Value) -> bool {
        let shows = Show::list(said);
        let read = shows.is_some();
        if let Some(shows) = shows {
            self.app_shows(j, shows);
        }
        read
    }

    fn app_shows(&self, j: &Arc<Joined>, shows: Vec<Show>) {
        j.app_shows(shows, now_ms());
        self.say_what_this_shows(j);
    }

    /// A person has left only when none of their devices is in the call:
    /// `attendee_left` for the last one, `attendee_device_left` while another
    /// is still in it.
    fn left_type(&self, room: &str, j: &Joined, node: &str, voice: Option<&str>) -> &'static str {
        let other = voice.is_some_and(|v| {
            j.attendees().iter().any(|n| n != node && self.voice_of(room, n).as_deref() == Some(v))
        });
        if other { "attendee_device_left" } else { "attendee_left" }
    }

    /// Whether another device of `node`'s person holds a leg of this call.
    fn other_device_linked(&self, room: &str, j: &Joined, node: &str, voice: Option<&str>) -> bool {
        let linked = lock(&j.linked).clone();
        voice.is_some_and(|v| linked.iter().any(|n| n != node && self.voice_of(room, n).as_deref() == Some(v)))
    }

    /// Edge's MLS runtime: two changes of the room's roster were made at once,
    /// and somebody, or everybody new, is not let into the room's groups until
    /// a later change names both. The running call goes on; the app says so.
    pub(crate) fn group_waits(&self, room: &str, call_id: &[u8; 32], member: Option<&str>, cause: &str) {
        let Some(j) = self.current(room).filter(|j| j.call_id == *call_id) else { return };
        tracing::info!(room, member, cause, "call: somebody is not let into the call yet");
        j.events.put(
            Some(format!("waits:{}", member.unwrap_or("all"))),
            json!({ "type": "member_waits", "member": member, "cause": cause }),
        );
    }

    /// A node joined this node's call in `room` (an answer to its ring, or
    /// the call's own reach): put it on the roster and the attendees.
    pub(crate) async fn member_joined(&self, room: &str, node: &str) {
        if let Some(j) = self.current(room) {
            j.said_it_is_in(node);
        }
        self.take_for_attendee(room, node).await;
    }

    /// The same for one that nothing but a link speaks for.
    async fn take_for_attendee(&self, room: &str, node: &str) {
        let Some(j) = self.current(room) else { return };
        lock(&j.left).remove(node);
        let Some(book) = self.book() else { return };
        self.seat_room(&book, room).await;
        let voice = self.voice_of(room, node);
        let already = voice.is_some()
            && j.attendees().iter().any(|n| n != node && self.voice_of(room, n) == voice);
        let fresh = lock(&j.attendees).insert(node.to_owned());
        if fresh && node != self.node {
            j.heard_somebody();
            self.stranded_input(&j, StrandedInput::Coming);
        }
        let Some(wire) = self.wire().await else { return };
        self.tell_roster(&book, room, &j, &wire).await;
        if fresh {
            tracing::info!(room, attendees = ?j.attendees(), "call: attendees set");
            self.tell_attendees(room, &j, &wire);
            j.events.put(
                Some(format!("att:{node}")),
                json!({ "type": if already { "attendee_device_joined" } else { "attendee_joined" },
                        "member": voice, "node": node }),
            );
        }
    }

    pub(crate) fn voice_of(&self, room: &str, node: &str) -> Option<String> {
        self.book().and_then(|b| b.voice_of(room, node))
    }

    /// Join (or open) `room`'s call as `person` (below the HTTP owner gate:
    /// the routes call this with the owner's pen). `extra_ring` names voices
    /// to ring beyond the room's roster (with their keys). As
    /// [`Self::join_now`], and it never answers for a call this node is
    /// leaving or has left for another (CIRISServer#1082): a give-way in
    /// flight in the room ([`Calls::give_way`]) is waited out, before the
    /// join and after it, and the answer is the call the node is in then.
    ///
    /// # Errors
    /// [`CallRefusal`]; `call.plumbing` when the call this join was in gave
    /// way and the other call could not be joined.
    pub async fn join(
        &self,
        room: &str,
        person: &Writer,
        body: &JoinBody,
        extra_ring: Vec<(String, Vec<u8>)>,
    ) -> Result<serde_json::Value, CallRefusal> {
        // A press during a give-way: the node is about to be in the other
        // call. Joining now would open or join a third beside it.
        if !self.give_ways.through(room, GIVE_WAY_WAIT).await {
            tracing::info!(room, "call: a give-way did not finish before the join; joining as things are");
        }
        let v = self.join_now(room, person, body, extra_ring).await?;
        // The call joined above may have given way while the join answered
        // (it joined the room's last call through its row; the member it
        // asked is in another call and named it, or rang it). The answer is
        // the call the node is in once that is through, never the one that
        // gave way: the app opens the frames socket of the call it is told.
        let gave_way = self.give_ways.in_flight(room);
        let now = call_after_give_way(&self.give_ways, room, GIVE_WAY_WAIT, || self.current(room)).await;
        let answer = join_answer(v["call_id"].as_str(), now.as_ref().map(|j| &j.call_id), gave_way);
        match (answer, now) {
            (JoinAnswer::TheCallNow, Some(j)) => Ok(self.join_view(&j, true).await),
            (JoinAnswer::GaveWayAndLost, _) => Err(refusal(
                503,
                "call.plumbing",
                "Calls aren't available on this device right now.",
                "the call gave way to another in the room, and that one could not be joined",
            )),
            _ => Ok(v),
        }
    }

    /// Join (or open) `room`'s call as `person`, without waiting out a
    /// give-way ([`Self::join`] does; [`Calls::give_way`] calls this, inside
    /// its own).
    ///
    /// A join of the room's live call through its call row (no ring heard)
    /// asks the room who is in it (a `ring {alert: notify}` for that call id;
    /// a member in it answers `end {answered}`) and waits up to
    /// [`ROW_JOIN_PROBE`] for that answer. A leg is no answer here, either
    /// way: edge 47.4.4 does not bring a media link held from this node's
    /// previous call into the next one (no leg until the link closes, about
    /// 16 s after the leave), and a link still held from a call just left
    /// shows as a leg to a member who has left too. An older member in the
    /// call does not answer: the node then opens a new call, as a released
    /// node does. With an answer, it
    /// tells the call's opener it joined (an `end {answered}`, as an answer
    /// to its ring). With none, nobody is in that call any more (they
    /// all left, or this node restarted and lost its marks): it leaves it,
    /// marks it over, and opens a new call that rings the room (an older
    /// call row is not tried: a room has one call at a time).
    ///
    /// # Errors
    /// [`CallRefusal`].
    pub(crate) async fn join_now(
        &self,
        room: &str,
        person: &Writer,
        body: &JoinBody,
        extra_ring: Vec<(String, Vec<u8>)>,
    ) -> Result<serde_json::Value, CallRefusal> {
        // The room's last call by its row, and once more: one that was opened
        // while this device stood before an empty one.
        let mut newer_than = Some(0);
        for last in [false, true] {
            let (v, by) = self.join_once(room, person, body, extra_ring.clone(), newer_than).await?;
            let (opener, at_ms) = match by {
                JoinedBy::Row(opener, at_ms) => (opener, at_ms),
                JoinedBy::Ring => return Ok(v),
                JoinedBy::Return { linked, with } => {
                    if self.they_are_still_in_it(room, linked, &with).await {
                        return Ok(v);
                    }
                    // They hung up, too: whoever presses call now calls them.
                    let (row, id) = self.current(room).map_or((None, None), |j| (j.call_row(), Some(j.call_id)));
                    let _ = self.leave_room(room, "empty").await;
                    if let Some(row) = row {
                        self.withdraw_call_row(room, person, &row).await;
                    }
                    // Nor is anybody in one from before it: only a newer one is looked
                    // at. Where its row does not open here yet, one from after this
                    // device left it, by clocks that differ a little.
                    let left = lock(&self.left_in).get(room).filter(|l| Some(l.call_id) == id).map(|l| l.at.elapsed().as_millis() as u64);
                    let at = self.when_opened(room, id).await;
                    if let Some(at) = at.or_else(|| left.map(|ms| now_ms().saturating_sub(ms + 2_000))) {
                        newer_than = Some(at);
                    }
                    tracing::info!(room, "call: everybody has left the call this device came back into; looking for a newer one, or opening one");
                    continue;
                }
            };
            if let Some(v) = self.somebody_is_in_it(room, v, &opener).await {
                return Ok(v);
            }
            // They said which call they are in: this device goes there. Opening
            // one of its own beside it left a person's two devices in two calls
            // (2026-12-26, both pressed in the same moment).
            let there = self.current(room).and_then(|j| j.no_other());
            let _ = self.leave_room(room, "empty").await;
            if let Some(i) = there {
                tracing::info!(room, "call: nobody is in the room's last call; a member named the one they are in, and this device goes there");
                self.goes_to(room, i);
                newer_than = None;
                break;
            }
            tracing::info!(room, "call: nobody is in the room's last call; leaving it for a newer one, or opening one");
            newer_than = (!last).then_some(at_ms);
        }
        Ok(self.join_once(room, person, body, extra_ring, newer_than).await?.0)
    }

    /// Everybody who could be in `j`, by room key: the others, and among them this
    /// person's own other devices.
    async fn who_could_be_in(&self, room: &str, j: &Joined) -> (BTreeSet<String>, BTreeSet<String>) {
        let (mut others, mut own) = (BTreeSet::new(), BTreeSet::new());
        for d in self.ring_targets(room, j.me(), true).await {
            if d.voice == j.me().voice {
                own.insert(d.key.clone());
            }
            others.insert(d.key);
        }
        (others, own)
    }

    /// The time on the row of the room's call `id`, where it is held.
    async fn when_opened(&self, room: &str, id: Option<[u8; 32]>) -> Option<u64> {
        let view = self.rooms.view(room).await.ok().flatten()?;
        self.rooms.call_rows(&view).await.into_iter().filter(|r| r.call_id.is_some() && r.call_id == id).map(|r| r.at_ms).max()
    }

    /// The room keys of those of the room's `devices` (nodes) that it can name.
    async fn keys_of_devices(&self, room: &str, j: &Joined, devices: &BTreeSet<String>) -> BTreeSet<String> {
        let Some(book) = self.book() else { return BTreeSet::new() };
        let all = self.ring_targets(room, j.me(), true).await;
        all.into_iter().filter(|d| book.node_of_key(room, &d.voice, &d.key).is_some_and(|n| devices.contains(&n))).map(|d| d.key).collect()
    }

    /// This device came back into the call it had just left ([`LeftIn`]). False:
    /// nobody is in it any more. Whoever was let in (`linked`) is asked for up to
    /// [`ROW_JOIN_PROBE`]; whoever was still on the way in cannot say that they are
    /// in it, only that they are not, and has a second for that. In a room of two only their "I am not in it" counts, and
    /// silence does not: on slow phones a word takes longer than that. In a larger
    /// one a device before 3.2 never says so ([`crate::call_ring::NOT_IN`]), and the
    /// silence of all who had been let in counts as well.
    ///
    /// `with`: the devices that were in it, and they have to say so. One of this
    /// person's own that was not is not waited for: a laptop that is off says nothing,
    /// and with it the word of the other person never counted. Whoever called again
    /// right after both had hung up sat in the old call, and nothing rang (Agent,
    /// 2026-12-29).
    async fn they_are_still_in_it(&self, room: &str, linked: bool, with: &BTreeSet<String>) -> bool {
        let Some(j) = self.current(room) else { return true };
        self.ask_who_is_in(room, &j).await;
        let (others, _) = self.who_could_be_in(room, &j).await;
        let were_in = match self.keys_of_devices(room, &j, with).await {
            none if none.is_empty() => others.clone(),
            some => some,
        };
        tracing::info!(room, linked, asked = others.len(), were_in = ?were_in, devices = ?with, "call: asked who is still in the call this device came back into");
        let deadline = tokio::time::Instant::now() + if linked { ROW_JOIN_PROBE } else { std::time::Duration::from_secs(1) };
        loop {
            if self.give_ways.in_flight(room) || !self.serves(&j) {
                return true;
            }
            if j.was_answered() {
                break;
            }
            if j.nobody_in_it(&others, &were_in) {
                return false;
            }
            // Whoever was in it says no: only what is left of [`NOT_IN_SETTLES`] is
            // waited out, also past the time to answer.
            if tokio::time::Instant::now() >= deadline && !j.all_said_no(&were_in) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        tracing::info!(room, answered = j.was_answered(), said_no = ?lock(&j.not_in).1, "call: nobody said for certain that everybody has left it");
        let pair = matches!(self.rooms.view(room).await, Ok(Some(v)) if v.roster.len() <= 2);
        if linked && !pair && !j.was_answered() {
            return false;
        }
        if let Some(me) = self.self_arc() {
            tokio::spawn(async move { me.gone_after_all(j, others, were_in).await });
        }
        true
    }

    /// The answer of [`Self::they_are_still_in_it`] may come later: then the others
    /// are taken off the call, and the next press calls them.
    async fn gone_after_all(self: Arc<Self>, j: Arc<Joined>, others: BTreeSet<String>, were_in: BTreeSet<String>) {
        let until = tokio::time::Instant::now() + HEARD_WITHIN;
        while tokio::time::Instant::now() < until && self.serves(&j) && !j.was_answered() {
            // A link can still stand from before, to somebody who has left since: a
            // leg to a device that says it is not in the call is none.
            if j.nobody_in_it(&others, &were_in) && self.they_said_no(&j) {
                tracing::info!(room = %j.room, "call: the others say that they are not in the call this device came back into");
                for n in j.other_devices() {
                    self.attendee_gone(&j.room, &j, &n).await;
                    let voice = self.voice_of(&j.room, &n);
                    j.events.put(
                        Some(format!("att:{n}")),
                        json!({ "type": self.left_type(&j.room, &j, &n, voice.as_deref()), "member": voice, "node": n,
                                "stream_id": serde_json::Value::Null, "left": "left", "truncated": false }),
                    );
                }
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
    }

    /// Whether every device a leg of `j` is up to said that it is not in the call.
    fn they_said_no(&self, j: &Joined) -> bool {
        let present = j.others_present();
        if present.is_empty() {
            return true;
        }
        let Some(book) = self.book() else { return false };
        let said = lock(&j.not_in).1.clone();
        present.iter().all(|n| {
            self.voice_of(&j.room, n).is_some_and(|v| said.iter().any(|k| book.node_of_key(&j.room, &v, k).as_ref() == Some(n)))
        })
    }

    /// `node` is in `j` no more.
    async fn attendee_gone(&self, room: &str, j: &Arc<Joined>, node: &str) {
        lock(&j.left).insert(node.to_owned());
        let was_in = lock(&j.attendees).remove(node);
        tracing::info!(room, left = %node, attendees = ?j.attendees(), "call: attendee left");
        if was_in {
            if let Some(w) = self.wire().await {
                self.tell_attendees(room, j, &w);
            }
        }
    }

    /// This device joined the room's last call by its row, which `opener`
    /// signed: the answer to the join (`v`) once somebody says that they are in
    /// it, or once this device is elsewhere. `None`: nobody is in it.
    async fn somebody_is_in_it(&self, room: &str, v: serde_json::Value, opener: &str) -> Option<serde_json::Value> {
        let Some(probed) = self.current(room).map(|j| j.call_id) else { return Some(v) };
        if let Some(j) = self.current(room) {
            j.probing.store(true, Ordering::Release);
            self.ask_who_is_in(room, &j).await;
        }
        // Everybody who could be in it, this person's other devices too. In a larger
        // room each of them has to say that they are not: who is in it is not known
        // here, and may be the one that is slow to speak.
        let (others, mut likely) = match self.current(room) {
            Some(j) => self.who_could_be_in(room, &j).await,
            None => Default::default(),
        };
        if !matches!(self.rooms.view(room).await, Ok(Some(v)) if v.roster.len() <= 2) {
            likely.clone_from(&others);
        }
        let deadline = tokio::time::Instant::now() + ROW_JOIN_PROBE;
        let present = loop {
            // A give-way in flight moves this node to another call: that is
            // not this probe's to judge, and leaving "empty" here would race
            // its join. [`Self::join`] answers with the call it lands in
            // (CIRISServer#1082).
            if self.give_ways.in_flight(room) {
                return Some(v);
            }
            match self.current(room) {
                // Left while the join was answering: nothing more to do.
                None => return Some(v),
                // Moved to another call meanwhile (a ring for it was heard
                // and this node gave way to it): that call is not this
                // probe's to judge (Client 12-18: both pressing call left
                // two people in two calls).
                Some(j) if j.call_id != probed => return Some(self.join_view(&j, true).await),
                Some(j) if j.was_answered() => break Some(j),
                // In its group, and with a leg to somebody in it: an older member
                // says nothing.
                Some(j) if j.in_group.load(Ordering::Acquire) && !j.others_present().is_empty() => {
                    j.mark_answered();
                    break Some(j);
                }
                // They said that they are in no call (`call_ring::NOT_IN`):
                // nobody is in this one.
                Some(j) if j.nobody_in_it(&others, &likely) => {
                    mark_call_over(probed);
                    break None;
                }
                Some(_) if call_is_over(&probed) => break None,
                Some(_) if tokio::time::Instant::now() >= deadline => break None,
                Some(_) => tokio::time::sleep(std::time::Duration::from_millis(250)).await,
            }
        };
        let j = present?;
        if j.me().key.as_deref() != Some(opener) {
            self.tell_opener_joined(room, &j, opener).await;
        }
        Some(v)
    }

    /// The call this node has just left in `room` with others in it.
    fn coming_back_to(&self, room: &str) -> Option<LeftIn> {
        let l = lock(&self.left_in).get(room).cloned()?;
        l.still(std::time::Instant::now(), call_is_over(&l.call_id)).then_some(l)
    }

    /// A join is under way on this node (in some room).
    pub(crate) fn join_under_way(&self) -> bool {
        self.joining.load(Ordering::SeqCst) > 0
    }

    /// This device is in a call, or about to be.
    pub(crate) fn in_a_call(&self) -> bool {
        self.join_under_way() || !lock(&self.joined).is_empty()
    }

    /// Ask the room's other members whether they are in `j`'s call: a
    /// `ring {alert: notify}` for its call id. A member in it answers
    /// `end {answered}` ([`crate::call_ring`]); a member in no call sees a
    /// notice; an older node in the call says nothing.
    pub(crate) async fn ask_who_is_in(&self, room: &str, j: &Joined) {
        let ask = crate::call_ring::Wire::Ring {
            room: room.to_owned(),
            call_id: j.call_id,
            video: j.video,
            since_ms: chrono::Utc::now().timestamp_millis(),
            alert: crate::call_ring::Alert::Notify.token().to_owned(),
        };
        // The person's own other devices too: one of them may be the one in it.
        for d in self.ring_targets(room, &j.me, true).await {
            if let Err(e) = self.send_ring(&d.key, &d.kem, &ask, &j.me).await {
                tracing::info!(room, error = %e, "call: could not ask a member whether it is in the call");
            }
        }
    }

    /// This node joined `j` through its call row, with no ring heard: tell
    /// the opener's device (an `end {answered}` to its room key, as the answer
    /// to a ring is), so its ring ends answered by this member.
    async fn tell_opener_joined(&self, room: &str, j: &Joined, opener: &str) {
        let Some(kem) = self.rooms.voice_kem_of(opener).await else { return };
        let msg = crate::call_ring::Wire::End {
            room: room.to_owned(),
            call_id: j.call_id,
            why: "answered".into(),
            joined_by: Some(j.me.voice.clone()),
            joined_key: j.me.key.clone(),
        };
        if let Err(e) = self.send_word(opener, &kem, msg, &j.me, std::time::Duration::ZERO).await {
            tracing::info!(room, error = %e, "call: could not tell the opener this node joined");
        }
    }

    /// [`Self::join`] once, and by what this device came into the call.
    /// `newer_than`: the room's last call row may be joined when it is newer than
    /// that; `None`, or no such row, and with no ring heard a new call opens.
    async fn join_once(
        &self,
        room: &str,
        person: &Writer,
        body: &JoinBody,
        extra_ring: Vec<(String, Vec<u8>)>,
        newer_than: Option<u64>,
    ) -> Result<(serde_json::Value, JoinedBy), CallRefusal> {
        if let Some(j) = self.current(room) {
            if let Some(said) = &body.shows {
                self.app_shows_now(&j, said);
            }
            if body.video_people.is_some_and(|n| j.app_does_video_with(n, now_ms())) {
                self.say_what_this_shows(&j);
            }
            return Ok((self.join_view(&j, true).await, JoinedBy::Ring));
        }
        // From here until this returns the join is in flight: counted by
        // `calls_joined_now`, so a host does not sleep between the accept
        // and the call landing in `joined`.
        let _joining = Joining::begin(&self.joining);
        let _here = self.joining_in.begin(room);
        let asked_alert = match body.alert.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(w) => Some(Alert::parse(w).ok_or_else(|| {
                refusal(
                    400,
                    "call.alert_unknown",
                    "That isn't a way of letting the room know about a call.",
                    "accepted: open, notify, ring",
                )
            })?),
        };
        let (view, me) = slow_step(room, "me_in", self.me_in(room, person)).await?;
        let book = self
            .book()
            .ok_or_else(|| refusal(503, "call.plumbing", "Calls aren't available on this device right now.", "no mesh"))?;
        let wire = self.wire().await.ok_or_else(|| {
            refusal(503, "call.plumbing", "Calls aren't available on this device right now.", "the mesh has no call wire")
        })?;
        // This device's room key signs its streams; the call's keys come from
        // the call's own group.
        let seat = slow_step(room, "call_seat", self.rooms.call_seat(room, person.iss())).await.ok_or_else(|| {
            refusal(
                503,
                "call.no_room_key",
                "This device doesn't have the room's key yet, so it can't start the call.",
                "this device's room key does not open here",
            )
        })?;
        // Edge founds or joins the call's group only in a room whose seat it
        // was told: a call pressed before the seats loop's first pass (or
        // right after this device was seated) tells it here. Nothing is sent
        // again where nothing changed.
        // This room's alone: the pass over all of them took up to 5.6 s on a
        // phone that was busy (2026-12-28), and it runs by itself anyway.
        if !slow_step(room, "tell_group_seat", self.rooms.tell_group_seat_of(room)).await {
            tracing::info!(room, "call: edge was not told this room's seat before the join");
        }
        let answering = self.ring.incoming_in(room);
        // It rang here until somebody else answered it: that is the room's call now.
        let newer = |i: &crate::call_ring::Incoming| newer_than.is_some_and(|t| i.since_ms() > t) && !call_is_over(&i.call_id);
        let mut on = self.ring.on_without_us(room).filter(|i| answering.is_none() && newer(i));
        if let Some(i) = &on {
            // Its row withdrawn: whoever was in it has left, and nobody need be asked.
            let since = i.since_ms().saturating_sub(60_000);
            let rows = slow_step(room, "call_rows", self.rooms.call_rows_since(&view, since)).await;
            if rows.iter().any(|r| r.withdrawn && r.call_id == Some(i.call_id)) {
                on = None;
            }
        }
        // "Rejoin": which call it is is known, and nothing is read for it. Unless one
        // that rang since is on: everybody had hung up and somebody called again, and
        // whoever pressed once the ring had stopped went back into the old call alone,
        // and the others came after them (CIRISServer#935).
        let back = if answering.is_none() && newer_than.is_some() { self.coming_back_to(room) } else { None };
        let back = back.filter(|l| on.as_ref().is_none_or(|i| i.call_id == l.call_id || i.heard() < l.at));
        // The call's row is read with the room's keys: grants held in the store
        // are installed first. Where no row is read they go in beside the join.
        if answering.is_none() && back.is_none() && on.is_none() {
            if let Err(e) = slow_step(room, "install_held_grants", self.rooms.install_held_grants(&view, person.iss())).await {
                tracing::info!(room, error = %e, "call: held grants not installed at join");
            }
        } else {
            let (rooms, view, iss) = (self.rooms.clone(), view.clone(), person.iss().to_owned());
            tokio::spawn(async move {
                if let Err(e) = rooms.install_held_grants(&view, &iss).await {
                    tracing::info!(room = %view.group, error = %e, "call: held grants not installed beside the join");
                }
            });
        }
        // EVERY device of the room this node can name goes on the call's
        // roster, not only the caller's (Client 12-06: in a call of three, B
        // never named C, so B refused A's relay of C's stream as naming an
        // ancestor off its roster, and held no leg to C). The person's own
        // other devices are among them.
        slow_step(room, "sync_bindings", self.rooms.sync_bindings()).await;
        book.seat(room, &self.node, &seat.voice, &seat.key);
        slow_step(room, "seat_room", self.seat_room(&book, room)).await;
        let mut attendees: BTreeSet<String> = BTreeSet::new();
        attendees.insert(self.node.clone());
        let mut by = JoinedBy::Ring;
        let (call_id, opened) = match (&answering, &back, &on) {
            (None, Some(l), _) => {
                tracing::info!(room, others = l.others.len(), left_ms = l.at.elapsed().as_millis() as u64, "call: back into the call this device has just left");
                attendees.extend(l.others.iter().cloned());
                by = JoinedBy::Return { linked: l.linked, with: l.others.clone() };
                (l.call_id, false)
            }
            (Some(i), ..) => {
                // The caller's device, by the room's own rows; not known, the
                // call's reach names it later.
                if let Some(n) = &i.node {
                    attendees.insert(n.clone());
                }
                (i.call_id, false)
            }
            (None, None, Some(i)) => {
                tracing::info!(room, "call: joining the call that somebody else answered");
                attendees.extend(i.node.clone());
                by = JoinedBy::Row(i.caller.address().to_owned(), i.since_ms());
                (i.call_id, false)
            }
            // No ring heard. A call opened WITHOUT a ring (alert open or
            // notify) leaves no incoming here, so a member pressing "call"
            // used to open a second call beside the live one (Client 12-06:
            // B opened its own call id 21 s after A's). The room's newest
            // call row, when it is recent and this node can read its call
            // id, IS the room's call: join it. A room has no "call ended"
            // row, so recency is the only liveness there is; joining an id
            // nobody is in any more is the same as opening one, and everyone
            // who presses call in the window meets on the same id.
            (None, None, None) => {
                let now = now_ms();
                let rows = if newer_than.is_some() { slow_step(room, "call_rows", self.rooms.call_rows(&view)).await } else { Vec::new() };
                let live = rows
                    .into_iter()
                    .filter(|r| !r.withdrawn && now.saturating_sub(r.at_ms) <= JOIN_EXISTING_WINDOW_MS)
                    .filter(|r| newer_than.is_some_and(|t| r.at_ms > t))
                    // A call this node left empty, declined or gave up on is
                    // not rejoined: the person pressing call again is
                    // starting one. A call it left while others were in it is
                    // not marked over, and is rejoined here.
                    .filter(|r| r.call_id.is_some_and(|id| !call_is_over(&id)))
                    .max_by_key(|r| r.at_ms);
                match live.and_then(|r| r.call_id.map(|id| (id, r.author, r.key, r.at_ms))) {
                    Some((id, voice, opener, at_ms)) => {
                        // The device that opened it, also when it is this
                        // person's own other one.
                        if let Some(n) = book.node_of_key(room, &voice, &opener) {
                            attendees.insert(n);
                        }
                        tracing::info!(room, "call: joining the room's live call (no ring was heard)");
                        by = JoinedBy::Row(opener, at_ms);
                        (id, false)
                    }
                    None => {
                        let mut fresh = [0u8; 32];
                        ciris_crypto::random::fill(&mut fresh)
                            .map_err(|e| refusal(503, "call.plumbing", "Calls aren't available on this device right now.", e.to_string()))?;
                        // The id says when it was opened: of several calls of
                        // the room the older one stays (`which_call`).
                        (crate::which_call::call_id_at(now, fresh), true)
                    }
                }
            }
        };
        let roster = slow_step(room, "roster", crate::call_wire::roster(&self.engine, &book, room)).await;
        let relay = body.relay.unwrap_or_else(|| relay_default(PHONE));
        tracing::info!(room, node = %self.node, attendees = ?attendees, "call: join attendees");
        let spec = JoinSpec {
            room: Arc::from(room),
            call_id: CallId(call_id),
            // Only the device that drew the id founds the call's group. A
            // rejoin, also after this node restarted, never does: two groups
            // would stand under one id.
            opened,
            signer: Some(Arc::clone(&seat.signer)),
            roster,
            attendees: attendees.iter().map(|n| PeerRef::new(n)).collect(),
            relay,
            layers: LayerPolicy::UNCAPPED,
        };
        let outcome = slow_step(room, "wire_join", wire.join(spec)).await.map_err(|e| refuse_wire(&e))?;
        // Answering a ring: the caller hears the answer after this node
        // joined (edge's `call_roster_changed` takes in a link already held to
        // a peer now on the roster, in either order).
        if answering.is_some() {
            let out = self.answer_ring(room, &me).await;
            tracing::info!(room, outcome = ?out, "call: answered the ring");
        }
        let media_refused_at_join = self.media_refused_not_on_roster();
        let alert = asked_alert.unwrap_or_else(|| Alert::default_for(view.roster.len()));
        let j = Arc::new(Joined {
            room: room.to_owned(),
            call_id,
            video: body.video,
            alert,
            me: me.clone(),
            node: self.node.clone(),
            opened,
            pen: person.clone(),
            relay,
            call_row: back.as_ref().and_then(|l| l.row.clone()).map(std::sync::OnceLock::from).unwrap_or_default(),
            own_stream: StdMutex::new(None),
            publish_pending: AtomicBool::new(false),
            share: StdMutex::new(None),
            events: EventBox::default(),
            socket_open: AtomicBool::new(false),
            wishes: StdMutex::default(),
            streams: StdMutex::new(HashMap::new()),
            linked: StdMutex::new(Vec::new()),
            told: StdMutex::default(),
            unproven: StdMutex::new(crate::call_present::Unproven::named(attendees.iter().filter(|n| **n != self.node).cloned())),
            attendees: StdMutex::new(attendees),
            left: StdMutex::new(BTreeSet::new()),
            lost: StdMutex::new(BTreeSet::new()),
            video_ok: AtomicBool::new(true),
            full: AtomicUsize::new(0),
            ring_notices: StdMutex::new(Vec::new()),
            ended: StdMutex::new(None),
            waiting: StdMutex::new(None),
            bitrate: StdMutex::new(None),
            limits: StdMutex::default(),
            video_people: StdMutex::new(body.video_people),
            video_word_since: StdMutex::default(),
            shows: StdMutex::new(((now_ms(), body.shows.as_ref().and_then(Show::list)), BTreeSet::new())),
            older: StdMutex::default(),
            media_refused_at_join,
            field: StdMutex::new(crate::field_log::CallLog::joined(room, &call_id, body.video, opened)),
            answered: AtomicBool::new(false),
            probing: AtomicBool::new(false),
            instead: StdMutex::new(None),
            not_in: StdMutex::default(),
            inside: AtomicBool::new(false),
            stranded: StdMutex::new(StrandedState::new(std::time::Instant::now())),
            rung: answering.is_some(),
            in_group: AtomicBool::new(false),
            answered_by: StdMutex::new(None),
            heard: StdMutex::new(back.as_ref().map_or_else(std::time::Instant::now, |l| l.heard)),
        });
        j.limits_changed(|_| ());
        self.say_what_this_shows(&j);
        // Whoever is named already is on the way in: no word of a lost connection
        // before they had the time to be let in.
        if !j.other_devices().is_empty() {
            self.stranded_input(&j, StrandedInput::Coming);
        }
        // No key to publish under before this device is in the call's group:
        // the stream waits for `Started` (`on_wire_event`).
        let waits = matches!(outcome, JoinOutcome::Waiting { .. });
        if let JoinOutcome::Waiting { cause } = outcome {
            *lock(&j.waiting) = Some(cause);
            j.publish_pending.store(true, Ordering::Release);
            j.events.put(Some("waiting".into()), json!({ "type": "call_waiting", "cause": cause }));
        }
        lock(&self.joined).insert(room.to_owned(), Arc::clone(&j));
        crate::shared_read::changed();
        self.ensure_pump(wire.clone());
        if answering.is_some() {
            self.tell_who_rang_behind(room, &j).await;
        }
        if !waits {
            // In the call's group at once (this node founded it, or was in it).
            self.stranded_input(&j, StrandedInput::JoinComplete);
            self.publish_own(&wire, &j).await;
        }
        if opened {
            // The ring first: writing the row took up to 2.8 s on a busy phone.
            if let Some(me_arc) = self.self_arc() {
                me_arc.start_ring(room.to_owned(), call_id, body.video, alert, me.clone(), extra_ring);
            }
            self.write_call_row(&view, person, &j).await;
        }
        if let Some(me_arc) = self.self_arc() {
            tokio::spawn(hold_to_call_size(me_arc, room.to_owned(), Arc::clone(&j)));
        }
        if let Some(me_arc) = self.self_arc() {
            tokio::spawn(sample_field(me_arc, room.to_owned(), Arc::clone(&j)));
        }
        tracing::info!(room, relay, video = body.video, opened, "call: joined as the member");
        let mut v = self.join_view(&j, false).await;
        v["alert"] = json!(alert.token());
        Ok((v, by))
    }

    /// The call row: the opener's, a sealed `chat:call:v1` content row. Where the
    /// call was left meanwhile, and is over, its row says so at once.
    async fn write_call_row(&self, view: &crate::rooms::RoomView, person: &Writer, j: &Arc<Joined>) {
        let inner = crate::rooms::map(vec![
            ("t", Value::Text("call".into())),
            ("call_id", Value::Bytes(j.call_id.to_vec())),
            ("video", Value::Bool(j.video)),
            ("alert", Value::Text(j.alert.token().into())),
        ]);
        match slow_step(&j.room, "call_row", self.rooms.send_dimension(view, person, CALL_DIMENSION, &inner, None)).await {
            Ok(s) => {
                let row = crate::rooms::hex_of(&s.id);
                let _ = j.call_row.set(row.clone());
                if call_is_over(&j.call_id) {
                    self.withdraw_call_row(&j.room, person, &row).await;
                }
            }
            Err(e) => tracing::warn!(room = %j.room, error = %e, "call: the call row was not written"),
        }
    }

    /// Publish this device's camera/microphone stream (or mark it pending
    /// until the start that waited goes through).
    async fn publish_own(&self, wire: &CallWire, j: &Joined) {
        if lock(&j.own_stream).is_some() {
            return;
        }
        let (codecs, framing) = if j.video {
            (CodecMap::new([CodecToken::Av1, CodecToken::H264, CodecToken::Opus]), Framing::Fragments)
        } else {
            (CodecMap::new([CodecToken::Opus]), Framing::None)
        };
        let Ok(codecs) = codecs else { return };
        match wire.publish_track(codecs, framing, StreamKind::Media).await {
            Ok(s) => {
                *lock(&j.own_stream) = Some(s);
                j.publish_pending.store(false, Ordering::Release);
            }
            Err(CallWireError::NoCall) => j.publish_pending.store(true, Ordering::Release),
            // Not in the call's group yet: published at `Started`.
            Err(e) if e.token() == "call_key_not_held" => j.publish_pending.store(true, Ordering::Release),
            Err(e) => {
                tracing::info!(room = %j.room, error = %e, "call: own track not published");
                j.events.put(None, json!({ "type": "publish_refused", "reason": e.token() }));
            }
        }
    }

    /// One reader of the node's call events (edge holds one queue per node).
    fn ensure_pump(&self, wire: CallWire) {
        if self.pump.swap(true, Ordering::AcqRel) {
            return;
        }
        let weak = self.me_weak.clone();
        tokio::spawn(async move {
            loop {
                let ev = tokio::select! {
                    e = wire.next_call_event() => e,
                    () = crate::node_control::stopping() => None,
                };
                let Some(ev) = ev else { break };
                let Some(c) = weak.upgrade() else { break };
                // This reader is the only one, for this call and every later
                // one: an event that panics is lost, the ones after it are not.
                let one = std::panic::AssertUnwindSafe(c.on_wire_event(&wire, ev));
                if futures_util::FutureExt::catch_unwind(one).await.is_err() {
                    tracing::error!("call: reading an event of the call panicked; going on with the next");
                }
            }
            if let Some(c) = weak.upgrade() {
                c.pump.store(false, Ordering::Release);
            }
        });
    }

    /// Feed one input to `j`'s stranded rule ([`stranded_step`]) and do what
    /// it says: put `stranded` / `stranded_over` on the socket, log it, and
    /// at the join's completion with a `stranded` held, start the join's one
    /// wait ([`STRANDED_AFTER_JOIN`]).
    fn stranded_input(&self, j: &Arc<Joined>, input: StrandedInput) {
        let now = std::time::Instant::now();
        let leg_up = !j.others_linked().is_empty();
        let (say, waited, wait) = {
            let mut st = lock(&j.stranded);
            let say = stranded_step(&mut st, input, leg_up, now);
            let waited = st.waited_ms(now);
            (say, waited, stranded_wait(&mut st, now))
        };
        let (room, call) = (crate::field_log::short(&j.room), hex::encode(&j.call_id[..6]));
        match say {
            StrandedSay::Nothing => {}
            StrandedSay::Held => {
                tracing::info!(target: "ciris_field", room = %room, call = %call, join_waited_ms = waited, "call stranded held (not let in yet, let in less than 5 s ago, or somebody is still on the way in)");
            }
            StrandedSay::DroppedHeld => {
                tracing::info!(target: "ciris_field", room = %room, call = %call, join_waited_ms = waited, "call stranded held dropped (a leg came up)");
            }
            StrandedSay::Stranded { held } => {
                if held {
                    tracing::info!(target: "ciris_field", room = %room, call = %call, join_waited_ms = waited, "call stranded held sent (no leg 5 s after the let-in)");
                }
                // One key for `stranded` and `stranded_over`: the later
                // replaces the earlier while the client has not read it.
                j.events.put(Some("stranded".into()), json!({ "type": "stranded" }));
            }
            StrandedSay::StrandedOver => {
                tracing::info!(target: "ciris_field", room = %room, call = %call, "call stranded over");
                j.events.put(Some("stranded".into()), json!({ "type": "stranded_over" }));
            }
        }
        if let Some(wait) = wait {
            if let Some(me) = self.self_arc() {
                let j = Arc::clone(j);
                tokio::spawn(async move {
                    tokio::time::sleep(wait).await;
                    // Ends with the join: a call left or given way says nothing.
                    if me.serves(&j) {
                        me.stranded_input(&j, StrandedInput::Tick);
                    }
                });
            }
        }
    }

    async fn on_wire_event(&self, wire: &CallWire, ev: WireEvent) {
        // The end this node asked for itself comes after it took the call off its
        // list, and "Rejoin" is back in the same call by then: it is about the stay
        // before, never about this one (2026-12-28: thrown out 17 ms after coming
        // back).
        if matches!(&ev, WireEvent::Ended(s) if asked_for_here(s.cause)) {
            return;
        }
        // A join in flight has started the call at edge and is still telling
        // the caller, or writing the call's row: what edge says meanwhile is
        // about that call. Dropped, a `Started` here would leave this
        // device's stream unpublished for the whole call.
        while lock(&self.joined).is_empty() && self.joining.load(Ordering::SeqCst) > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let Some(j) = lock(&self.joined).values().next().cloned() else {
            return;
        };
        let room = j.room.clone();
        lock(&j.field).wire(&ev);
        match ev {
            WireEvent::Waiting { cause, .. } => {
                *lock(&j.waiting) = Some(cause);
                j.events.put(Some("waiting".into()), json!({ "type": "call_waiting", "cause": cause }));
            }
            WireEvent::Started { .. } => {
                // Whoever answered a ring and waited was let in, and only somebody
                // in the call does that. A device that comes into a call it was in
                // before finds its own old place in the group, with nobody there:
                // after a restart, "call" led into the last call, long empty, and
                // rang nobody (Agent, 2026-12-28). There a leg says it, or a word.
                if lock(&j.waiting).take().is_some() {
                    if j.rung {
                        j.mark_answered();
                        j.heard_inside();
                    } else {
                        j.in_group.store(true, Ordering::Release);
                    }
                }
                j.events.put(Some("waiting".into()), json!({ "type": "call_started" }));
                // Let into the call's group: this join is complete.
                self.stranded_input(&j, StrandedInput::JoinComplete);
                if j.publish_pending.load(Ordering::Acquire) {
                    self.publish_own(wire, &j).await;
                }
            }
            WireEvent::Ended(summary) => self.ended_by_the_wire(&room, &j, &summary),
            WireEvent::FirstSound { steps, .. } => {
                j.events.put(
                    None,
                    json!({ "type": "first_sound", "asked_ms": steps.knocked_ms, "let_in_ms": steps.member_ms,
                            "heard_ms": steps.heard_ms }),
                );
            }
            // The call is not over: rows any member can write say it, so it
            // is a word to the person, not an end.
            WireEvent::GroupWentOn { .. } => {
                j.events.put(Some("group_went_on".into()), json!({ "type": "start_a_new_call", "why": "group_went_on" }));
            }
            WireEvent::Call { event, .. } => self.on_call_event(&room, &j, event).await,
        }
    }

    /// Edge ended this call by itself (an end this node asked for took the
    /// call off the joined list first). It is over here: pressing call opens
    /// a new one.
    fn ended_by_the_wire(&self, room: &str, j: &Arc<Joined>, summary: &ciris_edge::call::core::CallSummary) {
        if summary.call_id.0 != j.call_id {
            return;
        }
        let (token, id) = end_of(summary.cause);
        *lock(&j.ended) = Some((token, id));
        mark_call_over(j.call_id);
        {
            let mut map = lock(&self.joined);
            if map.get(room).is_some_and(|now| Arc::ptr_eq(now, j)) {
                map.remove(room);
            }
        }
        crate::shared_read::changed();
        tracing::info!(room, cause = summary.cause, "call: ended by the wire");
        j.events.put(
            None,
            json!({ "type": "call_ended", "call_id": hex::encode(j.call_id), "ended": token, "reason_id": id,
                    "cause": summary.cause }),
        );
        j.events.close();
    }

    async fn on_call_event(&self, room: &str, j: &Arc<Joined>, e: CallEvent) {
        match e {
            CallEvent::TrackPublished { stream } => {
                let mine = lock(&j.own_stream).is_some_and(|s| s == stream);
                if !mine && lock(&j.share).is_none_or(|s| s != stream) {
                    tracing::debug!("call: a track published that is neither own stream");
                }
            }
            CallEvent::PublishRefused { reason } => {
                j.events.put(None, json!({ "type": "publish_refused", "reason": reason }));
            }
            CallEvent::TrackBound {
                stream,
                publisher,
                kind,
            } => {
                let p = publisher.0.to_string();
                lock(&j.streams).insert(stream.0, (p.clone(), kind));
                lock(&j.unproven).bound(&p, std::time::Instant::now());
                if let Some(w) = self.wire().await {
                    j.ask_for_streams(&w);
                }
                // `member_joined` adds them and tells the wire; adding them here
                // first made it see nobody new, so the wire was never told.
                let new = !lock(&j.attendees).contains(&p);
                if new {
                    self.member_joined(room, &p).await;
                }
                let voice = self.voice_of(room, &p);
                let share = kind == StreamKind::Share;
                j.events.put(
                    Some(format!("s:{}", hex::encode(stream.0))),
                    json!({ "type": "stream_added", "member": voice, "node": p,
                            "stream_id": hex::encode(stream.0), "kind": if share { "share" } else { "media" } }),
                );
                if share {
                    j.events.put(None, json!({ "type": "share_started", "member": voice, "node": p,
                                               "stream_id": hex::encode(stream.0) }));
                }
            }
            CallEvent::TrackEnded {
                stream,
                leave,
                truncated,
            } => {
                let (p, kind) = lock(&j.streams)
                    .remove(&stream.0)
                    .unwrap_or_else(|| (String::new(), StreamKind::Media));
                let voice = self.voice_of(room, &p);
                j.events.put(
                    Some(format!("s:{}", hex::encode(stream.0))),
                    json!({ "type": "stream_ended", "member": voice, "node": p,
                            "stream_id": hex::encode(stream.0),
                            "ended": if leave { "left" } else { "ended" }, "truncated": truncated }),
                );
                if kind == StreamKind::Share {
                    j.events.put(None, json!({ "type": "share_stopped", "member": voice, "node": p,
                                               "stream_id": hex::encode(stream.0) }));
                }
                if leave && !p.is_empty() {
                    self.attendee_gone(room, j, &p).await;
                    j.events.put(
                        Some(format!("att:{p}")),
                        json!({ "type": self.left_type(room, j, &p, voice.as_deref()), "member": voice, "node": p,
                                "stream_id": hex::encode(stream.0), "left": "left", "truncated": truncated }),
                    );
                }
            }
            CallEvent::KeyframeWanted { stream } => {
                j.events.put(
                    Some(format!("kf:{}", hex::encode(stream.0))),
                    json!({ "type": "keyframe_wanted", "stream_id": hex::encode(stream.0) }),
                );
            }
            CallEvent::TargetBitrate { bps } => {
                let limit = (bps != u64::MAX).then_some(bps);
                *lock(&j.bitrate) = limit;
                j.events.put(Some("bitrate".into()), target_bitrate(bps));
                j.limits_changed(|l| l.bitrate(limit));
            }
            CallEvent::FrameLimit { most_bytes } => {
                let mut asked = None;
                j.limits_changed(|l| asked = l.frame(u64::try_from(most_bytes).unwrap_or(u64::MAX)));
                if let Some(asked) = asked {
                    let j = j.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(crate::video_limits::UNSURE).await;
                        j.limits_changed(|l| l.settle(asked));
                    });
                }
                // It can say that everybody is on a new node.
                self.look_for_older(j, |_| ());
            }
            CallEvent::Reach { linked } => {
                let now: Vec<String> = linked.iter().map(|p| p.0.to_string()).collect();
                let new: Vec<String> = {
                    let mut l = lock(&j.linked);
                    let new = now.iter().filter(|n| !l.contains(n)).cloned().collect();
                    l.clone_from(&now);
                    new
                };
                for n in new {
                    // Edge links the members of the room, so a link to a node
                    // that left this call says nothing about the call.
                    if n != self.node && !lock(&j.left).contains(&n) {
                        if !j.attendees().contains(&n) {
                            lock(&j.unproven).linked(&n, std::time::Instant::now());
                        }
                        self.take_for_attendee(room, &n).await;
                    }
                }
            }
            CallEvent::AttendeeLost { peer } => {
                let p = peer.0.to_string();
                // Not final: the node stays an attendee until it leaves or
                // the call ends, and a leg that returns says so.
                lock(&j.lost).insert(p.clone());
                j.limits_changed(|_| ());
                let voice = self.voice_of(room, &p);
                j.events.put(
                    Some(format!("att:{p}")),
                    json!({ "type": self.left_type(room, j, &p, voice.as_deref()), "member": voice, "node": p, "left": "lost" }),
                );
            }
            CallEvent::KeyRolled { epoch } => {
                j.events.put(Some("epoch".into()), json!({ "type": "epoch_rolled", "epoch": epoch }));
            }
            CallEvent::Stranded => self.stranded_input(j, StrandedInput::Stranded),
            // Edge 47: the uplink is shedding this node's own media (load
            // ladder), and when it clears.
            CallEvent::MediaWithheld { stream } => {
                j.events.put(Some("own_media".into()), json!({ "type": "own_media_withheld", "stream": hex::encode(stream.0) }));
            }
            // Edge 48 can keep a member's OWN stream of a call. This node never asks for
            // it, so none of the first two is expected; they are for the log if one comes.
            CallEvent::Keeping { on, .. } => tracing::warn!(room, on, "call: an own stream is kept, and nobody here asked for it"),
            CallEvent::KeepingStopped { reason, .. } => tracing::info!(room, reason, "call: an own stream is not kept"),
            CallEvent::RoomKeeping { keeping } => tracing::debug!(room, ?keeping, "call: what the room says of keeping a call"),
            CallEvent::MediaResumed { withheld_ms } => {
                j.events.put(Some("own_media".into()), json!({ "type": "own_media_resumed", "withheld_ms": withheld_ms }));
            }
            // Per-member legs: the path each one travels (direct / forwarded).
            // `member` is the node's room key (as on attendee events); the
            // socket adds `person` when this node can name it.
            CallEvent::LegUp { peer, path, opened_ms, .. } => {
                let p = peer.0.to_string();
                // Edge's stranded spell ends where a leg comes up.
                if p != self.node {
                    j.heard_somebody();
                    self.stranded_input(j, StrandedInput::LegUp);
                }
                let voice = self.voice_of(room, &p);
                if lock(&j.lost).remove(&p) && j.attendees().contains(&p) {
                    let ty = if self.left_type(room, j, &p, voice.as_deref()) == "attendee_left" {
                        "attendee_joined"
                    } else {
                        "attendee_device_joined"
                    };
                    j.events.put(Some(format!("att:{p}")), json!({ "type": ty, "member": voice, "node": p, "back": true }));
                }
                // A keyframe sent before this leg was up never reached that
                // member, who would wait for the next scheduled one (Client
                // 12-18: about 2 s): the app sends one now.
                let own: Vec<StreamId> = [lock(&j.own_stream).clone(), lock(&j.share).clone()].into_iter().flatten().collect();
                for s in own {
                    j.events.put(
                        Some(format!("kf:{}", hex::encode(s.0))),
                        json!({ "type": "keyframe_wanted", "stream_id": hex::encode(s.0), "why": "leg_up" }),
                    );
                }
                j.events.put(
                    Some(format!("leg:{p}")),
                    json!({ "type": "leg_up", "member": voice, "node": p, "path": path.as_str(), "opened_ms": opened_ms }),
                );
                j.limits_changed(|l| l.leg_up(&p, path.as_str()));
                self.look_for_older(j, |o| o.leg_up(&p, std::time::Instant::now()));
                if let Some(me) = self.self_arc() {
                    let j = j.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(crate::call_older::WAIT + std::time::Duration::from_millis(500)).await;
                        if me.current(j.room()).is_some_and(|c| Arc::ptr_eq(&c, &j)) {
                            me.look_for_older(&j, |_| ());
                        }
                    });
                }
                // One that was away may have started afresh.
                j.shows_not_told(&p);
                self.say_what_this_shows(j);
            }
            CallEvent::LegDown { peer, cause, up_for_ms, .. } => {
                let p = peer.0.to_string();
                let voice = self.voice_of(room, &p);
                j.events.put(
                    Some(format!("leg:{p}")),
                    json!({ "type": "leg_down", "member": voice, "node": p, "cause": cause, "up_for_ms": up_for_ms,
                            "member_linked": self.other_device_linked(room, j, &p, voice.as_deref()) }),
                );
                j.limits_changed(|l| l.leg_down(&p));
                self.look_for_older(j, |o| o.leg_down(&p));
            }
            // Once per member and attendee list; they can still join later.
            CallEvent::PeerMustUpdate { peer } => {
                let p = peer.0.to_string();
                j.events.put(
                    Some(format!("upd:{p}")),
                    json!({ "type": "member_must_update", "member": self.voice_of(room, &p), "node": p }),
                );
            }
            // Edge says it the moment two calls touch, and mostly one of the two gives
            // way a second or so later. It is said when it is still so after a while.
            CallEvent::PeerInOtherCall { peer } => {
                let (p, room, j) = (peer.0.to_string(), room.to_owned(), Arc::clone(j));
                let Some(me) = self.self_arc() else { return };
                tokio::spawn(async move {
                    tokio::time::sleep(OTHER_CALL_SAID_AFTER).await;
                    if me.serves(&j) && !j.others_present().contains(&p) {
                        j.events.put(
                            Some(format!("other:{p}")),
                            json!({ "type": "member_in_other_call", "member": me.voice_of(&room, &p), "node": p }),
                        );
                    }
                });
            }
            // `first_sound` says it, with the steps before it.
            CallEvent::FirstFrame { .. } => {}
            CallEvent::LegPathChanged { peer, from, to, .. } => {
                let p = peer.0.to_string();
                let voice = self.voice_of(room, &p);
                j.events.put(
                    Some(format!("leg:{p}")),
                    json!({ "type": "leg_path_changed", "member": voice, "node": p, "from": from.as_str(), "to": to.as_str() }),
                );
                j.limits_changed(|l| l.leg_up(&p, to.as_str()));
            }
        }
    }

    /// The join's answer (0.5.255's shape; fields edge 47 has no reading for
    /// are null, see the FSD).
    /// **Name the people in an answer or event** (Client 12-05 F7). Every
    /// `member` is a room key. Beside it `person` is the person's own
    /// identity, present only when this node has opened that room key's
    /// binding, and absent otherwise (never the room key repeated). An entry
    /// keyed by `person` with no `member` (`in_call.people`, `in_call.me`)
    /// gains `room_key` (the value it carried) under the same rule.
    pub(crate) fn name_people(&self, room: &str, v: &mut serde_json::Value) {
        name_people_with(v, &|k| self.rooms.person_behind(room, k));
    }

    /// [`Self::name_people`] over an owned value.
    pub(crate) fn named(&self, room: &str, mut v: serde_json::Value) -> serde_json::Value {
        self.name_people(room, &mut v);
        v
    }

    async fn join_view(&self, j: &Joined, already: bool) -> serde_json::Value {
        let v = self.join_view_raw(j, already).await;
        self.named(&j.room, v)
    }

    async fn join_view_raw(&self, j: &Joined, already: bool) -> serde_json::Value {
        let video = self.video_now(j);
        json!({
            "video_allowed": video.ok,
            "video_max_people": video.most,
            "room": j.room,
            "already_joined": already,
            "call_id": hex::encode(j.call_id),
            "call_row": j.call_row(),
            "stream_id": j.own_stream().map(|s| hex::encode(s.0)),
            "epoch": serde_json::Value::Null,
            "video": j.video,
            "frame_budget_bytes": frame_budget(j.video),
            "service_tier": serde_json::Value::Null,
            "state": self.state_of(j),
            "attendees": j.attendees().iter().map(|n| self.voice_of(&j.room, n).unwrap_or_else(|| n.clone())).collect::<Vec<_>>(),
            "attendee_people": self.people_of(&j.room, &j.attendees()),
            "in_call": self.in_call_view(j),
            "reach": self.reach_view(&j.room, &j.attendees()).await,
            "legs": j.others_linked(),
            "relay": { "relaying": serde_json::Value::Null, "relaying_for": 0, "relaying_for_nodes": 0, "serve_seat": false },
            "frames_socket": format!("/v1/chat/{}/call/frames", j.room),
            "frames_ticket": issue_ticket(&j.room),
            "media_refused": self.media_refused_view(j),
        })
    }

    /// Edge's count of media links refused at open because the peer is not
    /// on the running call's roster.
    fn media_refused_not_on_roster(&self) -> u64 {
        self.mesh()
            .and_then(|m| m.metrics_totals().get(MEDIA_REFUSED_NOT_ON_ROSTER).copied())
            .unwrap_or(0)
    }

    /// `{reason: "mesh_media_refused_not_on_roster", count}` when a media
    /// link was refused that way since this call was joined, else null.
    fn media_refused_view(&self, j: &Joined) -> serde_json::Value {
        let n = self.media_refused_not_on_roster().saturating_sub(j.media_refused_at_join);
        if n == 0 {
            serde_json::Value::Null
        } else {
            json!({ "reason": MEDIA_REFUSED_NOT_ON_ROSTER, "count": n })
        }
    }

    fn state_of(&self, j: &Joined) -> serde_json::Value {
        if let Some((token, id)) = *lock(&j.ended) {
            return json!({ "state": "ended", "ended": token, "reason_id": id });
        }
        match *lock(&j.waiting) {
            Some(cause) => json!({ "state": "degraded", "epoch": serde_json::Value::Null, "reason": cause }),
            None => json!({ "state": "live" }),
        }
    }

    /// Whether this device's app may send pictures now. Read at least once a
    /// second while the call runs.
    fn video_now(&self, j: &Joined) -> VideoNow {
        let here: BTreeSet<String> = j.devices_in_it().intersection(&j.devices_here()).cloned().collect();
        // Who is only named says nothing, and need not be an older one.
        let proven = j.those_proven(&here);
        let others = lock(&j.limits).video_people(&proven);
        let people = self.people_among(j, here);
        let mut since = lock(&j.video_word_since);
        let v = video_among(people, j.app_video_people(), others, &mut since, std::time::Instant::now());
        j.video_ok.store(v.ok, Ordering::Relaxed);
        v
    }

    /// How many people `devices` are in `j`'s call, this device's person
    /// included.
    fn people_among(&self, j: &Joined, devices: BTreeSet<String>) -> usize {
        let mut people: BTreeSet<String> = BTreeSet::new();
        people.insert(j.me.voice.clone());
        for n in devices {
            people.insert(self.voice_of(&j.room, &n).unwrap_or(n));
        }
        people.len()
    }

    fn people_of(&self, room: &str, nodes: &[String]) -> serde_json::Value {
        serde_json::Value::Array(
            nodes
                .iter()
                .map(|n| {
                    let v = self.voice_of(room, n).unwrap_or_else(|| n.clone());
                    json!({ "member": v, "person": v, "node": n })
                })
                .collect(),
        )
    }

    /// Who is in the call, ONE ENTRY PER PERSON (in a private room the
    /// person is the voice; the person behind it is on no row).
    fn in_call_view(&self, j: &Joined) -> serde_json::Value {
        let linked = j.others_linked();
        let mut people: Vec<(String, Vec<String>, bool)> = Vec::new();
        // This person's other devices in the call.
        let mut mine: Vec<String> = Vec::new();
        for n in j.attendees().into_iter().chain(linked.iter().cloned()) {
            if n == self.node {
                continue;
            }
            let person = self.voice_of(&j.room, &n).unwrap_or_else(|| n.clone());
            if person == j.me.voice {
                if !mine.contains(&n) {
                    mine.push(n);
                }
                continue;
            }
            let up = linked.contains(&n);
            match people.iter_mut().find(|(p, _, _)| *p == person) {
                Some((_, nodes, c)) => {
                    if !nodes.contains(&n) {
                        nodes.push(n);
                    }
                    *c |= up;
                }
                None => people.push((person, vec![n], up)),
            }
        }
        json!({
            "me": { "node": self.node, "person": j.me.voice, "other_devices": mine },
            "people": people.into_iter().map(|(p, n, c)| json!({ "person": p, "nodes": n, "connected": c })).collect::<Vec<_>>(),
        })
    }

    /// Whether each other member of `room` can be heard from, as THIS node
    /// sees it (a warning, never a refusal).
    async fn reach_view(&self, room: &str, attendees: &[String]) -> serde_json::Value {
        let me_voice = self.current(room).map(|j| j.me.voice.clone());
        let roster = match self.rooms.view(room).await {
            Ok(Some(v)) => v.roster,
            _ => Vec::new(),
        };
        let mesh = self.mesh();
        let mut out = Vec::new();
        for v in roster {
            if Some(&v) == me_voice.as_ref() {
                continue;
            }
            let nodes: Vec<String> = self.book().map(|b| b.nodes_of(room, &v)).unwrap_or_default();
            let live = nodes.iter().any(|n| mesh.as_ref().is_some_and(|m| m.knows_peer(n)));
            let in_call = nodes.iter().any(|n| attendees.contains(n));
            out.push(json!({
                "member": v, "person": v, "nodes": nodes, "in_call": in_call,
                "last_heard_ms_ago": serde_json::Value::Null,
                "reachable_now": if live { json!(true) } else { serde_json::Value::Null },
                "reach_state": if live { "live" } else { "unknown" },
            }));
        }
        json!({ "view": "this_node", "members": out })
    }

    /// Withdraw the call row this node wrote when it opened a call that is
    /// now over. Best effort: a failure is logged and the leave stands.
    pub async fn withdraw_call_row(&self, room: &str, person: &Writer, row_hex: &str) {
        let Some(id) = crate::rooms::row_of_hex(row_hex) else { return };
        let view = match self.rooms.view(room).await {
            Ok(Some(v)) => v,
            _ => return,
        };
        match self.rooms.retract(&view, person, &id, false).await {
            Ok(_) => tracing::info!(room, "call: the opener left an empty call; its call row is withdrawn"),
            Err(e) => tracing::info!(room, error = %e, "call: the ended call's row was not withdrawn"),
        }
    }

    /// Leave this node's call in `room`, if any.
    pub async fn leave_room(&self, room: &str, why: &str) -> Option<serde_json::Value> {
        let j = self.forget(room, why)?;
        if let Some(w) = self.wire().await {
            // `end_call` delivers the signed end before the links are
            // released (edge 323e7598).
            if let Err(e) = w.end_call() {
                tracing::info!(room, error = %e, "call: end_call");
            }
        }
        {
            let mut e = lock(&j.ended);
            if e.is_none() {
                // A call that gave way to another in the room is not over for
                // the person: `call_replaced` named the call this node joins.
                *e = Some(if why == "replaced" { ("replaced", "call.end.replaced") } else { ("hung_up", "call.end.hung_up") });
            }
        }
        j.events.close();
        lock(&j.field).summary(why);
        tracing::info!(room, why, "call: left");
        Some(json!({
            "room": room,
            "left": why,
            "stream_id": j.own_stream().map(|s| hex::encode(s.0)),
            "summary": serde_json::Value::Null,
        }))
    }

    /// Leave every call this node is in as `backgrounded` (edge 47's
    /// `CallWire::leave_call(true)`: the others read `left: backgrounded`,
    /// not a stall; CSD-134). The host's `enter_background` calls it.
    pub async fn leave_all_backgrounded(&self) -> usize {
        let rooms: Vec<String> = lock(&self.joined).keys().cloned().collect();
        let mut n = 0;
        for room in rooms {
            let Some(j) = self.forget(&room, "backgrounded") else { continue };
            if let Some(w) = self.wire().await {
                if let Err(e) = w.leave_call(true) {
                    tracing::info!(room, error = %e, "call: leave_call(backgrounded)");
                }
            }
            {
                let mut e = lock(&j.ended);
                if e.is_none() {
                    *e = Some(("backgrounded", "call.end.backgrounded"));
                }
            }
            j.events.close();
            tracing::info!(room, "call: left (backgrounded)");
            n += 1;
        }
        n
    }

    /// Leave every call this node is in.
    pub async fn leave_all(&self, why: &str) -> usize {
        let rooms: Vec<String> = lock(&self.joined).keys().cloned().collect();
        let mut n = 0;
        for room in rooms {
            if self.leave_room(&room, why).await.is_some() {
                n += 1;
            }
        }
        n
    }

    /// Push one encoded frame on this device's own stream (the frames
    /// socket's reader; tests below the gate).
    ///
    /// # Errors
    /// A token naming why the frame was refused.
    pub async fn push_frame(&self, room: &str, codec_id: u8, layer: (u8, u8, u8), payload: Vec<u8>) -> Result<(), String> {
        let j = self.current(room).ok_or("call.not_joined")?;
        let stream = j.own_stream().ok_or("not_published")?;
        self.push_on(&j, stream, codec_id, layer, payload).await
    }

    /// Whether `j` is still the call this node is in, in its room. False once
    /// it was left, and once it gave way to another call ([`Calls::give_way`]
    /// leaves it and joins the other): the room's call is then another
    /// `Joined`, or none for the moment between the two.
    pub(crate) fn serves(&self, j: &Arc<Joined>) -> bool {
        self.current(&j.room).is_some_and(|c| Arc::ptr_eq(&c, j))
    }

    /// Push one frame from the frames socket opened for `j`, and only into
    /// `j`: a socket serves the call it was opened for and no other.
    ///
    /// [`Calls::push_frame`] pushes into whatever call the room has now. A
    /// socket outlives its call by the time its client takes to close it, and
    /// through that door a socket whose call gave way went on publishing into
    /// the call that replaced it while it received nothing: one-sided media
    /// for a client that held the old socket (CIRISEdge#1180, which was this).
    ///
    /// # Errors
    /// `call.not_joined` when `j` is no longer the room's call, else as
    /// [`Calls::push_frame`].
    pub(crate) async fn push_frame_of(&self, j: &Arc<Joined>, codec_id: u8, layer: (u8, u8, u8), payload: Vec<u8>) -> Result<(), String> {
        if !self.serves(j) {
            return Err("call.not_joined".into());
        }
        let stream = j.own_stream().ok_or("not_published")?;
        self.push_on(j, stream, codec_id, layer, payload).await
    }

    async fn push_on(&self, j: &Joined, stream: StreamId, codec_id: u8, layer: (u8, u8, u8), payload: Vec<u8>) -> Result<(), String> {
        let codec = CodecClass::from_byte(codec_id).ok_or("codec_unknown")?;
        if codec != CodecClass::Opaque && !j.video_ok.load(Ordering::Relaxed) {
            return Err("video_two_people_only".into());
        }
        let wire = self.wire().await.ok_or("call.plumbing")?;
        let frame = MediaFrame {
            codec,
            layer: Layer {
                spatial: layer.0,
                temporal: layer.1,
                quality: layer.2,
            },
            bytes: payload,
            capture_ms: u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0),
        };
        wire.push_media(stream, frame).map_err(|e| e.token().to_owned())
    }

    /// The next received frame of this node's call, in the socket's v1
    /// layout's fields. `None` when no call runs.
    pub async fn next_frame(&self) -> Option<Incoming> {
        let wire = self.wire().await?;
        let f = wire.next_call_frame().await?;
        Some(Incoming {
            codec_id: f.codec.byte(),
            layer: (f.layer.spatial, f.layer.temporal, f.layer.quality),
            publisher: f.publisher.0.to_string(),
            stream_id: f.stream.0,
            epoch: f.epoch,
            chunk_seq: f.chunk_seq,
            source_ts_ms: f.source_ms,
            frame_seq: f.frame_seq,
            payload: f.bytes,
        })
    }

    /// The next JSON event of this node's call in `room` (the socket's
    /// event writer; tests). `None` once the call is left.
    pub async fn next_event(&self, room: &str) -> Option<serde_json::Value> {
        let j = self.current(room)?;
        j.events.next().await
    }

    /// The person's voice, its key, and this node: what a ring or a decline
    /// is signed off as.
    pub async fn from_for(&self, room: &str, person: &Writer) -> Option<From> {
        let view = self.rooms.view(room).await.ok()??;
        let (voice, kem) = self.rooms.voice_kem(&view, person.iss()).await?;
        let key = self.rooms.call_seat(room, person.iss()).await.map(|s| s.key);
        Some(From { voice, key, kem })
    }

    /// Decline the ring this device is hearing in `room`.
    pub async fn decline(&self, room: &str, person: &Writer, reason: &str) -> Option<serde_json::Value> {
        let from = self.from_for(room, person).await;
        self.decline_ring(room, reason, from).await
    }

    async fn state_json(&self, room: &str) -> serde_json::Value {
        let mine = match self.current(room) {
            Some(j) => Some(json!({
                "attendee_people": self.people_of(room, &j.attendees()),
                "reach": self.reach_view(room, &j.attendees()).await,
                "in_call": self.in_call_view(&j),
                "stream_id": j.own_stream().map(|s| hex::encode(s.0)),
                "state": self.state_of(&j),
                "frame_budget_bytes": frame_budget(j.video),
                "service_tier": serde_json::Value::Null,
                "attendees": j.attendees(),
                "legs": j.others_linked(),
                "relay": { "relaying": serde_json::Value::Null, "relaying_for": 0, "relaying_for_nodes": 0, "serve_seat": false },
                "video": j.video,
                "call_id": hex::encode(j.call_id),
            })),
            None => None,
        };
        let recent = self.recent_calls(room).await;
        json!({
            "room": room,
            "live": mine.is_some() || !recent.is_empty(),
            "joined": mine,
            "recent_attendees": recent.iter().map(|c| c["opened_by"].clone()).collect::<Vec<_>>(),
            "calls": recent,
            "room_may_keep": {
                "allowed": false,
                "reason_id": "call.room_may_keep.not_yet",
                "says": "Calls aren't saved. Nobody in this room can keep a recording yet.",
            },
            "visible_to_watcher": {
                "visible": true,
                "reason_id": "call.visible_to_watcher.visible",
                "says": "Someone watching your network can see that you're on a call, not what's said.",
            },
            "save_state": "not_saved",
        })
    }

    /// The room's call rows from the last [`LIVE_WINDOW_MS`] that this node
    /// can open: `{call_id, video, alert, opened_by, row}`.
    pub async fn recent_calls(&self, room: &str) -> Vec<serde_json::Value> {
        let Ok(Some(view)) = self.rooms.view(room).await else {
            return Vec::new();
        };
        let now = now_ms();
        self.rooms
            .call_rows(&view)
            .await
            .into_iter()
            .filter(|r| now.saturating_sub(r.at_ms) <= LIVE_WINDOW_MS)
            .map(|r| {
                json!({
                    "row": r.row, "call_id": r.call_id.map(hex::encode), "video": r.video,
                    "alert": Alert::of_row(r.alert.as_deref()).token(), "opened_by": r.author,
                    "at_ms": r.at_ms, "withdrawn": r.withdrawn,
                })
            })
            .collect()
    }
}

impl Calls {
    /// The room's call as a list entry shows it (`GET /v1/communities`
    /// `call`, CSD-134 §2.3): `null`, or `{live, video, opened_by, since_ms,
    /// people, joined_here}`. Live = this node is in the room's call, or a
    /// call row under [`LIVE_WINDOW_MS`] old and not withdrawn is held.
    /// `people` is `null` until presence rows exist (a node outside a call
    /// cannot count it); the client shows "Call live" without a number.
    pub async fn call_summary(&self, view: &crate::rooms::RoomView) -> serde_json::Value {
        let now = now_ms();
        let here = self.current(&view.group);
        // Outside a call only a row of the last minute counts; no other is read.
        let since_ms = if here.is_some() { 0 } else { now.saturating_sub(LIVE_WINDOW_MS) };
        let rows = self.rooms.call_rows_since(view, since_ms).await;
        // The row of the call this node is in, else the newest live row.
        let row = match &here {
            Some(j) => rows
                .iter()
                .filter(|r| r.call_id == Some(j.call_id()) || j.call_row().as_deref() == Some(r.row.as_str()))
                .max_by_key(|r| r.at_ms)
                .or_else(|| rows.iter().filter(|r| !r.withdrawn).max_by_key(|r| r.at_ms)),
            None => rows
                .iter()
                .filter(|r| !r.withdrawn && now.saturating_sub(r.at_ms) <= LIVE_WINDOW_MS)
                .max_by_key(|r| r.at_ms),
        };
        if here.is_none() && row.is_none() {
            return serde_json::Value::Null;
        }
        json!({
            "live": true,
            "video": here.as_ref().map_or_else(|| row.is_some_and(|r| r.video), |j| j.video),
            "opened_by": row.map(|r| r.author.clone()),
            "since_ms": row.map(|r| r.at_ms),
            "people": serde_json::Value::Null,
            "joined_here": here.is_some(),
        })
    }
}

/// Edge's token for a media link refused at open: its peer is not on the
/// call's roster.
pub const MEDIA_REFUSED_NOT_ON_ROSTER: &str = "mesh_media_refused_not_on_roster";

/// A call row this recent counts as live.
pub const LIVE_WINDOW_MS: u64 = 60_000;

/// A member pressing "call" joins the room's newest call row when it is at
/// most this old (and opens a new call otherwise).
pub const JOIN_EXISTING_WINDOW_MS: u64 = 10 * 60 * 1000;

/// A step of a join that takes this long is logged with its name.
const SLOW_STEP: std::time::Duration = std::time::Duration::from_millis(500);

/// Await one step of a join and log it when it was slow: a join that takes
/// seconds then says where they went (field 2026-12-18: a `POST /call` took
/// 12 s before it named its attendees, and nothing said which wait it was).
async fn slow_step<T>(room: &str, step: &'static str, f: impl std::future::Future<Output = T>) -> T {
    let t = std::time::Instant::now();
    let out = f.await;
    let took = t.elapsed();
    if took >= SLOW_STEP {
        tracing::info!(room, step, took_ms = u64::try_from(took.as_millis()).unwrap_or(u64::MAX), "call: a step of the join was slow");
    }
    out
}

/// So long after edge heard of it the app is told that somebody is in another call:
/// which of two calls stays is settled within some 5 s.
const OTHER_CALL_SAID_AFTER: std::time::Duration = std::time::Duration::from_secs(8);

/// So long after the first "I am not in that call" somebody who is in it can
/// still say so.
const NOT_IN_SETTLES: std::time::Duration = std::time::Duration::from_millis(1500);

/// Whether nobody is in a call: `said` who are not in it, of `others` who could
/// be; `since` the first said so.
/// While one of `likely`, the likeliest to be in it, has said nothing, that is not
/// enough. For a call joined by its row these are this person's own other devices
/// (up to 0.7.9 they do not hear the question; being let in says so too, within the
/// probe), for one that is come back into the devices that were in it.
fn nobody_in_it(said: &BTreeSet<String>, others: &BTreeSet<String>, likely: &BTreeSet<String>, since: Option<std::time::Duration>) -> bool {
    since.is_some_and(|s| others.is_subset(said) || (likely.is_subset(said) && s >= NOT_IN_SETTLES))
}

/// How long a join through the room's call row waits for a leg to another
/// member before it reads the call as empty (see [`Calls::join`]).
pub const ROW_JOIN_PROBE: std::time::Duration = std::time::Duration::from_secs(4);

/// How long a join waits for a give-way in flight in its room to be through
/// (CIRISServer#1082). A give-way leaves one call, withdraws its row and joins
/// the other; the harness records show 155 to 560 ms between the leave and
/// the join, and a join's own steps can take seconds on a loaded device.
pub const GIVE_WAY_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// How long the frames socket waits for a give-way in flight in its room
/// before it refuses `call.not_joined` (CIRISServer#1082: the app reads that
/// refusal as the end of the call). A refusal after this is a real one.
pub const SOCKET_GIVE_WAY_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// Whether a call this node leaves is over for it (`why`: the leave's reason).
/// Left with others still in it (`others_present`), it is not: the person
/// pressing call again rejoins it. `replaced` (it gave way to another call)
/// and `empty` (a join found nobody in it) are always over.
#[must_use]
pub fn left_call_is_over(why: &str, others_present: bool) -> bool {
    matches!(why, "replaced" | "empty") || !others_present
}

/// The calls that are over as far as this process knows: the ones it left
/// empty, the rings it declined, and the rings whose caller gave up (ids are
/// random, so one set). A call in here is never the room's "live call" that
/// pressing call joins.
/// How many ended calls are remembered (far more than ten minutes of calls).
const OVER_KEPT: usize = 256;
/// The calls that are over, and what `f` makes of them, kept where it answers `true`:
/// a member whose node restarts between a call ending and their next press of call
/// must not walk into the ended call (Client 12-06).
fn with_over(f: impl FnOnce(&mut Vec<String>) -> bool) {
    use crate::own_facts::kept::{here, ALL, CALLS_OVER};
    static ONE_AT_A_TIME: StdMutex<()> = StdMutex::new(());
    let _one = lock(&ONE_AT_A_TIME);
    let kept = here();
    let mut ids: Vec<String> = kept.get(CALLS_OVER, ALL).unwrap_or_default();
    if f(&mut ids) {
        kept.put(CALLS_OVER, ALL, &ids);
    }
}

/// Is call `id` over as far as this node knows?
pub(crate) fn call_is_over(id: &[u8; 32]) -> bool {
    use crate::own_facts::kept::{here, ALL, CALLS_OVER};
    let id = hex::encode(id);
    here().get::<Vec<String>>(CALLS_OVER, ALL).is_some_and(|q| q.contains(&id))
}

/// This node learned that call `id` is over for it: it left it, declined its
/// ring, or its caller stopped ringing with nobody in it.
pub(crate) fn mark_call_over(id: [u8; 32]) {
    let id = hex::encode(id);
    with_over(|q| {
        if q.contains(&id) {
            return false;
        }
        q.push(id);
        let too_many = q.len().saturating_sub(OVER_KEPT);
        q.drain(..too_many);
        true
    });
}

/// Call `id` is not over after all.
fn mark_call_on(id: [u8; 32]) {
    let id = hex::encode(id);
    with_over(|q| {
        let had = q.len();
        q.retain(|o| *o != id);
        q.len() != had
    });
}

/// Edge's causes for an end that this node asked for.
fn asked_for_here(cause: &str) -> bool {
    matches!(cause, "call_end_host" | "call_end_left" | "call_end_backgrounded")
}

/// How an end by edge's call wire reads here: the state's token and the id of
/// its words.
fn end_of(cause: &str) -> (&'static str, &'static str) {
    match cause {
        "call_not_let_in" => ("not_let_in", "call.end.not_let_in"),
        "call_group_left" | "call_not_a_member" => ("removed", "call.end.removed"),
        "call_group_stranded" => ("lost", "call.end.start_a_new_call"),
        "call_start_failed" => ("not_started", "call.end.not_started"),
        "call_end_backgrounded" => ("backgrounded", "call.end.backgrounded"),
        _ => ("hung_up", "call.end.hung_up"),
    }
}

/// The largest frame as `ready` and the call's answers have always named it. An
/// app that goes by it does not read `video_limits`, so it cannot hear that an
/// older device in the call takes less: it stays what every one of them takes.
const READY_FRAME_BYTES: usize = 1 << 20;

fn frame_budget(video: bool) -> serde_json::Value {
    if video {
        json!(READY_FRAME_BYTES.min(ciris_edge::call::fragment::MAX_FRAME_BYTES))
    } else {
        serde_json::Value::Null
    }
}

/// Watch a call this node just joined for [`CALL_FULL_WINDOW`]: if it holds
/// more than [`CALL_MAX_PEOPLE`] people, say so and leave.
async fn hold_to_call_size(calls: Arc<Calls>, room: String, mine: Arc<Joined>) {
    let until = tokio::time::Instant::now() + CALL_FULL_WINDOW;
    while tokio::time::Instant::now() < until {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        match calls.current(&room) {
            Some(j) if Arc::ptr_eq(&j, &mine) => {}
            _ => return,
        }
        // One whose link is gone may come back and keeps the place.
        let people = calls.people_among(&mine, mine.devices_in_it());
        if !call_has_room(people) {
            mine.full.store(people, Ordering::Release);
            tokio::time::sleep(std::time::Duration::from_millis(800)).await;
            if matches!(calls.current(&room), Some(j) if Arc::ptr_eq(&j, &mine)) {
                let _ = calls.leave_room(&room, "left").await;
            }
            return;
        }
    }
}

// ─── Socket tickets ──────────────────────────────────────────────────────────

const TICKET_TTL: std::time::Duration = std::time::Duration::from_secs(30);

fn tickets() -> &'static StdMutex<HashMap<String, (String, std::time::Instant)>> {
    static T: std::sync::OnceLock<StdMutex<HashMap<String, (String, std::time::Instant)>>> = std::sync::OnceLock::new();
    T.get_or_init(|| StdMutex::new(HashMap::new()))
}

fn issue_ticket(room: &str) -> String {
    let mut b = [0u8; 32];
    if ciris_crypto::random::fill(&mut b).is_err() {
        return String::new();
    }
    let t = hex::encode(b);
    let mut m = lock(tickets());
    m.retain(|_, (_, at)| at.elapsed() < TICKET_TTL);
    m.insert(t.clone(), (room.to_owned(), std::time::Instant::now()));
    t
}

fn spend_ticket(ticket: &str, room: &str) -> bool {
    match lock(tickets()).remove(ticket) {
        Some((r, at)) => r == room && at.elapsed() < TICKET_TTL,
        None => false,
    }
}

fn origin_ok(headers: &HeaderMap) -> bool {
    let Some(origin) = headers
        .get(axum::http::header::ORIGIN)
        .and_then(|v| v.to_str().ok())
    else {
        return true;
    };
    let host = headers
        .get(axum::http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let origin_host = origin.split("://").nth(1).unwrap_or(origin);
    !host.is_empty() && origin_host.eq_ignore_ascii_case(host)
}

// ─── Routes ──────────────────────────────────────────────────────────────────

async fn owner_pen(st: &ChatState, headers: &HeaderMap) -> Result<Writer, Response> {
    let owner = crate::contacts_chat::require_owner(st, headers).await?;
    crate::communities::chat_pen_of(st, headers, &owner).await
}

async fn join(
    State(st): State<ChatState>,
    headers: HeaderMap,
    Path(room): Path<String>,
    body: Option<Json<JoinBody>>,
) -> Response {
    let room = st.rooms.call_room(&room).await;
    let pen = match owner_pen(&st, &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let body = body.map(|Json(b)| b).unwrap_or_default();
    st.rooms.reach_now(&room);
    match st.rooms.calls().join(&room, &pen, &body, Vec::new()).await {
        Ok(v) => (StatusCode::OK, Json(v)).into_response(),
        Err(r) => r.response(),
    }
}

#[derive(Deserialize, Default)]
struct LeaveQuery {
    #[serde(default)]
    left: Option<String>,
}

/// Every 5 s while `j` is this node's call in `room`: one field sample
/// (src/field_log.rs). Ends when the call is left.
async fn sample_field(calls: Arc<Calls>, room: String, j: Arc<Joined>) {
    let mut tick = crate::loop_cadence::Cadence::new("call_field_sample", crate::field_log::WINDOW);
    loop {
        tokio::select! {
            () = tick.tick() => {}
            () = crate::node_control::stopping() => return,
        }
        if !calls.current(&room).is_some_and(|c| Arc::ptr_eq(&c, &j)) {
            return;
        }
        let call = calls.call_counters().await;
        let (mesh, gauges) = calls
            .mesh()
            .map(|m| (m.metrics_totals(), m.link_gauges()))
            .unwrap_or_default();
        lock(&j.field).sample(call, mesh, gauges.0, gauges.1);
    }
}

/// `POST /v1/chat/{room}/call/stats`: the client's own facts for the field
/// log (resolution, decoded fps, encoder bitrate, codec, camera). Logged only.
async fn client_stats(
    State(st): State<ChatState>,
    headers: HeaderMap,
    Path(room): Path<String>,
    Json(b): Json<crate::field_log::ClientFacts>,
) -> Response {
    let room = st.rooms.call_room(&room).await;
    if let Err(r) = crate::contacts_chat::require_owner(&st, &headers).await {
        return r;
    }
    if st.rooms.calls().current(&room).is_none() {
        return refuse_with(StatusCode::CONFLICT, "call.not_joined", "Join the call first.", json!({}));
    }
    crate::field_log::client_facts(&room, &b);
    StatusCode::NO_CONTENT.into_response()
}

fn leg_json(l: &ciris_edge::call::core::LegStats) -> serde_json::Value {
    json!({
        "member": l.member.0.to_string(), "link": l.link, "path": format!("{:?}", l.path),
        "up_for_ms": l.up_for_ms, "opened_ms": l.opened_ms, "rtt_ms": l.rtt_ms, "queue_ms": l.queue_ms,
        "send_bps": l.send_bps, "recv_bps": l.recv_bps, "datagrams_lost": l.datagrams_lost,
        "datagrams_replayed": l.datagrams_replayed, "frames_lost": l.frames_lost,
        "chunks_skipped": l.chunks_skipped, "jitter_ms": l.jitter_ms, "reorder_window": l.reorder_window,
        "paused_ms": l.paused_ms, "media_congested": l.media_congested, "media_in_shed": l.media_in_shed,
    })
}

fn stream_json(s: &ciris_edge::call::core::StreamStats) -> serde_json::Value {
    json!({
        "stream": s.stream.to_string(), "own": s.own, "publisher": s.publisher.0.to_string(),
        "kind": format!("{:?}", s.kind), "top_layer": format!("{:?}", s.top_layer),
        "chunks": s.chunks, "bytes": s.bytes, "frames": s.frames, "fps_x100": s.fps_x100,
        "keyframes_wanted": s.keyframes_wanted, "skipped": s.skipped, "late": s.late,
        "duplicates": s.duplicates, "frames_incomplete": s.frames_incomplete, "truncated": s.truncated,
        "since_ms": s.since_ms, "ended_at_ms": s.ended_at_ms,
    })
}

/// `GET /v1/chat/{room}/call/numbers`: what this device's call measures, for whoever
/// measures calls. Read-only, for the owner's session: it names the devices in it.
async fn numbers(State(st): State<ChatState>, headers: HeaderMap, Path(room): Path<String>) -> Response {
    let room = st.rooms.call_room(&room).await;
    if let Err(r) = crate::contacts_chat::require_owner(&st, &headers).await {
        return r;
    }
    let calls = st.rooms.calls();
    match calls.numbers().await {
        Some(v) if calls.current(&room).is_some() => (StatusCode::OK, Json(v)).into_response(),
        _ => refuse_with(StatusCode::CONFLICT, "call.not_joined", "Join the call first.", json!({})),
    }
}

fn leave_reason(q: Option<&str>) -> Option<&'static str> {
    match q.map(str::trim) {
        None | Some("" | "left") => Some("left"),
        Some("backgrounded") => Some("backgrounded"),
        Some(_) => None,
    }
}

async fn leave(
    State(st): State<ChatState>,
    headers: HeaderMap,
    Path(room): Path<String>,
    axum::extract::Query(q): axum::extract::Query<LeaveQuery>,
) -> Response {
    let room = st.rooms.call_room(&room).await;
    if let Err(r) = crate::contacts_chat::require_owner(&st, &headers).await {
        return r;
    }
    let Some(why) = leave_reason(q.left.as_deref()) else {
        return refuse_with(
            StatusCode::BAD_REQUEST,
            "call.leave_reason_unknown",
            "That isn't a reason for leaving a call.",
            json!({ "accepted": ["left", "backgrounded"] }),
        );
    };
    let calls = st.rooms.calls();
    // The opener leaving a call nobody else is in: the call is over, and its
    // row says so (a withdrawn call row is not rung and is never joined). A
    // member who was never in it (declined, or away) and presses call a
    // moment later must ring, not sit alone in the ended call (Client 12-06).
    // Nobody else is in it when nobody joined or answered who has not left again
    // (`devices_here`); only the opener has a row to withdraw. Until 2026-12-15 the opener in a room of
    // two withdrew the row whoever was linked; that stranded the other member
    // in a call whose row was gone, and the opener's next "call" opened a
    // second call beside it (field 2026-12-14). A row left standing over a
    // call everyone has left is caught when it is joined: the join finds no
    // one in it and opens a new call (`Calls::join`).
    let ended_row = calls
        .current(&room)
        .filter(|j| j.devices_here().is_empty())
        .and_then(|j| j.call_row());
    let out = calls.leave_room(&room, why).await;
    if let (Some(row), Some(_)) = (ended_row, &out) {
        if let Ok(pen) = owner_pen(&st, &headers).await {
            calls.withdraw_call_row(&room, &pen, &row).await;
        }
    }
    match out {
        Some(s) => (StatusCode::OK, Json(s)).into_response(),
        None => (StatusCode::OK, Json(json!({ "room": room, "left": "not_in_call" }))).into_response(),
    }
}

async fn state(State(st): State<ChatState>, headers: HeaderMap, Path(room): Path<String>) -> Response {
    let room = st.rooms.call_room(&room).await;
    if let Err(r) = crate::contacts_chat::require_owner(&st, &headers).await {
        return r;
    }
    (StatusCode::OK, Json(st.rooms.calls().state_json(&room).await)).into_response()
}

#[derive(Deserialize)]
struct RelayBody {
    relay: bool,
}

async fn set_relay(
    State(st): State<ChatState>,
    headers: HeaderMap,
    Path(room): Path<String>,
    Json(body): Json<RelayBody>,
) -> Response {
    let room = st.rooms.call_room(&room).await;
    if let Err(r) = crate::contacts_chat::require_owner(&st, &headers).await {
        return r;
    }
    let calls = st.rooms.calls();
    if calls.current(&room).is_none() {
        return refuse_with(StatusCode::CONFLICT, "call.not_joined", "Join the call first.", json!({}));
    }
    let r = match calls.wire().await {
        Some(w) => w.set_call_relay(body.relay).map_err(|e| refuse_wire(&e)),
        None => Err(refusal(503, "call.plumbing", "Calls aren't available on this device right now.", "no call wire")),
    };
    match r {
        Ok(()) => (
            StatusCode::OK,
            Json(json!({ "room": room, "relaying": body.relay, "relaying_for": 0,
                         "relaying_for_nodes": 0, "serve_seat": false })),
        )
            .into_response(),
        Err(e) => e.response(),
    }
}

#[derive(Deserialize)]
struct LayersOf {
    member: String,
    policy: serde_json::Value,
}

/// One person, or the whole of what the app shows.
#[derive(Deserialize)]
#[serde(untagged)]
enum LayersBody {
    One(LayersOf),
    All {
        members: Vec<LayersOf>,
        #[serde(default)]
        others: Option<serde_json::Value>,
    },
}

/// The devices `member` names in a room of `(device, room key)` seats: a device
/// itself, a person's room key, or the person as the app knows them
/// (`person_of`, where this node has read whose key it is).
fn devices_named(seats: &[(String, String)], member: &str, person_of: &dyn Fn(&str) -> Option<String>) -> Vec<String> {
    seats
        .iter()
        .filter(|(node, voice)| node == member || voice == member || person_of(voice).as_deref() == Some(member))
        .map(|(node, _)| node.clone())
        .collect()
}

#[derive(Deserialize)]
struct ShowsBody {
    shows: serde_json::Value,
}

/// `POST /v1/chat/{room}/call/shows`: what this device's app can show now, the
/// whole list. The others in the call hear it, and their `video_limits` says
/// what all can.
async fn shows(State(st): State<ChatState>, headers: HeaderMap, Path(room): Path<String>, Json(b): Json<ShowsBody>) -> Response {
    let room = st.rooms.call_room(&room).await;
    if let Err(r) = crate::contacts_chat::require_owner(&st, &headers).await {
        return r;
    }
    let calls = st.rooms.calls();
    let Some(j) = calls.current(&room) else {
        return refuse_with(StatusCode::CONFLICT, "call.not_joined", "Join the call first.", json!({}));
    };
    if !calls.app_shows_now(&j, &b.shows) {
        return refuse_with(
            StatusCode::BAD_REQUEST,
            "call.bad_shows",
            "This device couldn't read what the app can show.",
            json!({ "expected": "[{\"codec\": \"h264\" or \"av1\", \"max_height\": pixels}]" }),
        );
    }
    StatusCode::NO_CONTENT.into_response()
}

async fn layers(
    State(st): State<ChatState>,
    headers: HeaderMap,
    Path(room): Path<String>,
    Json(b): Json<LayersBody>,
) -> Response {
    let room = st.rooms.call_room(&room).await;
    if let Err(r) = crate::contacts_chat::require_owner(&st, &headers).await {
        return r;
    }
    let calls = st.rooms.calls();
    let Some(j) = calls.current(&room) else {
        return refuse_with(StatusCode::CONFLICT, "call.not_joined", "Join the call first.", json!({}));
    };
    let bad = || {
        refuse_with(
            StatusCode::BAD_REQUEST,
            "call.bad_layer_policy",
            "That quality setting isn't one this device understands.",
            json!({ "expected": "{max_spatial,max_temporal,max_quality} or \"audio_only\"" }),
        )
    };
    let seats = calls.book().map(|bk| bk.seats_of(&room)).unwrap_or_default();
    let devices = |member: &str| devices_named(&seats, member, &|k| st.rooms.person_behind(&room, k));
    let mut said = match b {
        LayersBody::One(o) => {
            let Some(policy) = Wanted::of(&o.policy) else { return bad() };
            // Every one of that person's devices.
            let nodes = devices(&o.member);
            if nodes.is_empty() {
                return refuse_with(
                    StatusCode::NOT_FOUND,
                    "call.no_such_member",
                    "That person isn't in this room.",
                    json!({ "expected": "a person, their room key, or one of their devices" }),
                );
            }
            lock(&j.wishes).of_some(&nodes, policy);
            json!({ "member": o.member, "devices": nodes.len(), "policy": policy.said() })
        }
        LayersBody::All { members, others } => {
            let others = match others.filter(|o| !o.is_null()) {
                Some(o) => match Wanted::of(&o) {
                    Some(w) => Some(w),
                    None => return bad(),
                },
                None => None,
            };
            let mut by_device = HashMap::new();
            // Somebody who left while the app was writing this stops nobody else's.
            let mut not_here = Vec::new();
            for m in members {
                let Some(policy) = Wanted::of(&m.policy) else { return bad() };
                let nodes = devices(&m.member);
                if nodes.is_empty() {
                    not_here.push(m.member);
                }
                by_device.extend(nodes.into_iter().map(|n| (n, policy)));
            }
            let out = json!({ "devices": by_device.len(), "others": others.map(Wanted::said), "not_in_this_room": not_here });
            lock(&j.wishes).of_all(by_device, others);
            out
        }
    };
    if let Some(w) = calls.wire().await {
        j.ask_for_streams(&w);
    }
    said["applied"] = json!("subscribe_cap");
    said["saves"] = json!("network, decode and render on this device");
    (StatusCode::OK, Json(said)).into_response()
}

#[derive(Deserialize, Default)]
struct SocketQuery {
    #[serde(default)]
    ticket: Option<String>,
}

async fn frames_socket(
    State(st): State<ChatState>,
    headers: HeaderMap,
    Path(room): Path<String>,
    axum::extract::Query(q): axum::extract::Query<SocketQuery>,
    ws: WebSocketUpgrade,
) -> Response {
    let room = st.rooms.call_room(&room).await;
    if !origin_ok(&headers) {
        return refuse_with(
            StatusCode::FORBIDDEN,
            "call.cross_origin",
            "This call can only be opened from this device's own page.",
            json!({}),
        );
    }
    let ticketed = q.ticket.as_deref().is_some_and(|t| spend_ticket(t, &room));
    if !ticketed {
        if let Err(r) = crate::contacts_chat::require_owner(&st, &headers).await {
            return r;
        }
    }
    let calls = st.rooms.calls();
    // A socket opened while this node gives way to another call in the room
    // (it left one call and is joining the other) opens on the call the node
    // is in once that is through: refused in the gap, the app ended the call
    // the node was about to be in (CIRISServer#1082). It still serves that
    // one call and no other (#1036).
    let Some(j) = call_after_give_way(&calls.give_ways, &room, SOCKET_GIVE_WAY_WAIT, || calls.current(&room)).await else {
        return refuse_with(StatusCode::CONFLICT, "call.not_joined", "Join the call first.", json!({}));
    };
    if j.socket_open.swap(true, Ordering::AcqRel) {
        return refuse_with(
            StatusCode::CONFLICT,
            "call.socket_already_open",
            "This call already has a frames connection open.",
            json!({}),
        );
    }
    ws.on_upgrade(move |socket| pump(socket, calls, room, j))
}

async fn pump(socket: WebSocket, calls: Arc<Calls>, room: String, j: Arc<Joined>) {
    use futures_util::{SinkExt, StreamExt};
    let (mut tx, mut rx) = socket.split();
    let (out_tx, mut out_rx) = tokio::sync::mpsc::channel::<Message>(256);
    let writer = tokio::spawn(async move {
        while let Some(m) = out_rx.recv().await {
            if tx.send(m).await.is_err() {
                break;
            }
        }
    });
    // Node → client: frames (binary), while this socket's call is the room's
    // call. It used to stop only when the room had NO call. After a give-way
    // the room has another call, so the old socket's task went on and took
    // that call's frames, or stopped for good if it looked during the moment
    // between the leave and the join: which of the two was timing.
    let (cf, jf, out_f) = (Arc::clone(&calls), Arc::clone(&j), out_tx.clone());
    let frame_task = tokio::spawn(async move {
        loop {
            if !cf.serves(&jf) {
                break;
            }
            let Some(f) = cf.next_frame().await else {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                continue;
            };
            let wanted = {
                let kind = lock(&jf.streams).get(&f.stream_id).map_or(StreamKind::Media, |(_, k)| *k);
                let people = lock(&jf.attendees).len();
                lock(&jf.wishes).of(&f.publisher, kind, people)
            };
            let layer = Layer {
                spatial: f.layer.0,
                temporal: f.layer.1,
                quality: f.layer.2,
            };
            if wanted.is_some_and(|w| !w.admits(f.codec_id, layer)) {
                continue;
            }
            if let Ok(bytes) = call_frames::encode_incoming(&f) {
                if out_f.send(Message::Binary(bytes.into())).await.is_err() {
                    break;
                }
            }
        }
    });
    // Node → client: events (text).
    let (je, out_e, ce) = (Arc::clone(&j), out_tx.clone(), Arc::clone(&calls));
    let event_task = tokio::spawn(async move {
        while let Some(v) = je.events.next().await {
            let v = ce.named(&je.room, v);
            if out_e.send(Message::Text(v.to_string().into())).await.is_err() {
                return;
            }
        }
    });
    // Connecting, ready, in_call, video_allowed, full and ended, from the
    // call's own state.
    let (cw, jw, out_w, room_w) = (Arc::clone(&calls), Arc::clone(&j), out_tx.clone(), room.clone());
    let mut watch_task = tokio::spawn(async move {
        let since_ms = chrono::Utc::now().timestamp_millis();
        let opened = std::time::Instant::now();
        let mut connecting_sent: u8 = 0;
        let mut ready_sent = false;
        let mut last_video = None;
        let mut last_in_call: Option<serde_json::Value> = None;
        let mut tick: u32 = 0;
        loop {
            let due = match connecting_sent {
                0 => true,
                1 => !ready_sent && opened.elapsed() >= CONNECTING_AGAIN_AFTER,
                _ => false,
            };
            if due {
                connecting_sent += 1;
                let reach = cw.reach_view(&room_w, &jw.attendees()).await;
                let members: Vec<serde_json::Value> = reach["members"]
                    .as_array()
                    .map(|a| a.iter().map(|m| m["member"].clone()).collect())
                    .unwrap_or_default();
                let m = cw.named(&room_w, json!({ "type": "connecting", "members": members, "since_ms": since_ms, "reach": reach }));
                if out_w.send(Message::Text(m.to_string().into())).await.is_err() {
                    break;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            if tick % 4 == 0 {
                let v = cw.video_now(&jw);
                // Said again where only the reason changed: the one who had to
                // update has left, and there are still too many for a device.
                let said = (v.ok, (!v.ok).then_some((v.cause, v.most)));
                if last_video != Some(said) {
                    last_video = Some(said);
                    let mut m = json!({ "type": "video_allowed", "allowed": v.ok, "people": v.people,
                                        "max_people": v.most, "reason_id": VIDEO_NOT_NOW });
                    if !v.ok {
                        m["cause"] = json!(v.cause);
                    }
                    if out_w.send(Message::Text(m.to_string().into())).await.is_err() {
                        break;
                    }
                }
            }
            if tick % 4 == 2 {
                let v = cw.named(&room_w, cw.in_call_view(&jw));
                if last_in_call.as_ref() != Some(&v) {
                    let mut m = v.clone();
                    m["type"] = json!("in_call");
                    last_in_call = Some(v);
                    if out_w.send(Message::Text(m.to_string().into())).await.is_err() {
                        break;
                    }
                }
            }
            tick = tick.wrapping_add(1);
            let full = jw.full.load(Ordering::Acquire);
            if full > 0 {
                let _ = out_w.send(Message::Text(call_full_json(full).to_string().into())).await;
                let _ = out_w
                    .send(Message::Close(Some(axum::extract::ws::CloseFrame {
                        code: axum::extract::ws::close_code::NORMAL,
                        reason: "call_full".into(),
                    })))
                    .await;
                break;
            }
            let ended = *lock(&jw.ended);
            if let Some((token, id)) = ended {
                let m = json!({ "type": "call_ended", "ended": token, "reason_id": id });
                let _ = out_w.send(Message::Text(m.to_string().into())).await;
                let _ = out_w
                    .send(Message::Close(Some(axum::extract::ws::CloseFrame {
                        code: axum::extract::ws::close_code::NORMAL,
                        reason: token.into(),
                    })))
                    .await;
                break;
            }
            // `ready`: a member is linked and this device's stream is bound.
            if !ready_sent && jw.own_stream().is_some() && !jw.others_linked().is_empty() {
                ready_sent = true;
                let m = json!({ "type": "ready", "frame_budget_bytes": frame_budget(jw.video),
                                "fragmenting": jw.video });
                if out_w.send(Message::Text(m.to_string().into())).await.is_err() {
                    break;
                }
            }
        }
    });

    // Client → node: publish each frame, refusing in a text event.
    let mut why = "lost";
    // The watcher ends when it has said the socket's last word (`call_ended`
    // or `call_full`, then a Close frame). The client is given
    // SOCKET_CLOSE_GRACE to answer the Close, and then the socket ends here:
    // a client that ignores the Close does not keep a socket of a call that
    // is over.
    let mut over = Box::pin(async {
        let _ = (&mut watch_task).await;
        tokio::time::sleep(SOCKET_CLOSE_GRACE).await;
    });
    // When the client heard last that there is no stream to publish into yet.
    let mut not_yet: Option<std::time::Instant> = None;
    loop {
        let msg = tokio::select! {
            m = rx.next() => m,
            () = crate::node_control::stopping() => { why = "left"; break; }
            () = &mut over => { why = "left"; break; }
        };
        let Some(msg) = msg else { break };
        let bytes = match msg {
            Ok(Message::Binary(b)) => b,
            Ok(Message::Close(_)) => {
                why = "left";
                break;
            }
            Ok(_) => continue,
            Err(_) => break,
        };
        let refusal = match call_frames::decode_outgoing(&bytes) {
            Err(e) => Some(json!({ "type": "publish_refused", "reason": e.token() })),
            Ok(f) => match calls.push_frame_of(&j, f.codec_id, f.layer, f.payload).await {
                Ok(()) => None,
                // This socket's call is over or gave way: its frames go
                // nowhere, and the client is told which refusal it is.
                Err(r) if r == "call.not_joined" => Some(json!({
                    "type": "publish_refused", "reason": "call_over", "reason_id": "call.not_joined" })),
                Err(r) if r == "video_two_people_only" => {
                    let v = calls.video_now(&j);
                    Some(json!({
                        "type": "publish_refused", "reason": "video_two_people_only", "reason_id": VIDEO_NOT_NOW,
                        "cause": v.cause, "max_people": v.most }))
                }
                Err(r) if r == "call_frame_too_large" || r.contains("too_large") => Some(json!({
                    "type": "publish_refused", "reason": "over_budget",
                    "budget": lock(&j.limits).frame_budget() })),
                // Before this device is let in there is nothing to publish into: said
                // once a second, not for each of 25 to 40 frames, on a device that
                // has its hands full just then (Agent, 2026-12-28).
                Err(r) if r == "not_published" && not_yet.is_some_and(|at| at.elapsed() < std::time::Duration::from_secs(1)) => None,
                Err(r) => {
                    not_yet = (r == "not_published").then(std::time::Instant::now);
                    Some(json!({ "type": "publish_refused", "reason": "call_error", "detail": r }))
                }
            },
        };
        if let Some(r) = refusal {
            let _ = out_tx.send(Message::Text(r.to_string().into())).await;
        }
    }
    drop(over);
    frame_task.abort();
    event_task.abort();
    watch_task.abort();
    drop(out_tx);
    let _ = writer.await;
    // Only the call this socket was opened for: after this node gave way to
    // another call (`Calls::give_way`) the old socket ends, and must not
    // leave the call that replaced it.
    if calls.current(&room).is_some_and(|c| Arc::ptr_eq(&c, &j)) {
        let _ = calls.leave_room(&room, why).await;
    }
}

fn share_ticket_room(room: &str) -> String {
    format!("{room}#share")
}

async fn share(State(st): State<ChatState>, headers: HeaderMap, Path(room): Path<String>) -> Response {
    let room = st.rooms.call_room(&room).await;
    if let Err(r) = crate::contacts_chat::require_owner(&st, &headers).await {
        return r;
    }
    let calls = st.rooms.calls();
    let Some(j) = calls.current(&room) else {
        return refuse_with(StatusCode::CONFLICT, "call.not_joined", "Join the call first.", json!({}));
    };
    let video = calls.video_now(&j);
    if !video.ok {
        return refuse_with(
            StatusCode::CONFLICT,
            VIDEO_NOT_NOW,
            if video.cause == VIDEO_DEVICE_LIMIT {
                "There are more people in this call than one of the devices can show, so it's voice only."
            } else {
                "Somebody in this call needs to update CIRIS. Until then, it's voice only."
            },
            json!({ "max_people": video.most, "cause": video.cause }),
        );
    }
    if let Some(live) = *lock(&j.share) {
        return refuse_with(
            StatusCode::CONFLICT,
            "call.share_already_live",
            "You're already sharing your screen.",
            json!({ "stream_id": hex::encode(live.0) }),
        );
    }
    let Some(w) = calls.wire().await else {
        return refusal(503, "call.plumbing", "Calls aren't available on this device right now.", "no call wire").response();
    };
    let Ok(codecs) = CodecMap::new([CodecToken::Av1, CodecToken::H264]) else {
        return refusal(503, "call.share_unavailable", "Sharing your screen isn't available on this device yet.", "codec map").response();
    };
    let stream = match w.publish_track(codecs, Framing::Fragments, StreamKind::Share).await {
        Ok(s) => s,
        Err(e) => {
            return refuse_with(
                StatusCode::SERVICE_UNAVAILABLE,
                "call.share_unavailable",
                "Sharing your screen isn't available on this device yet.",
                json!({ "detail": e.to_string() }),
            )
        }
    };
    *lock(&j.share) = Some(stream);
    (
        StatusCode::OK,
        Json(json!({
            "room": room,
            "kind": "share",
            "stream_id": hex::encode(stream.0),
            "frames_ticket": issue_ticket(&share_ticket_room(&room)),
            "frame_budget_bytes": frame_budget(true),
        })),
    )
        .into_response()
}

async fn stop_share(calls: &Calls, j: &Joined) -> Option<StreamId> {
    let live = lock(&j.share).take()?;
    if let Some(w) = calls.wire().await {
        if let Err(e) = w.unpublish_track(live) {
            tracing::warn!(error = %e, "call: ending the share stream failed");
        }
    }
    Some(live)
}

async fn unshare(State(st): State<ChatState>, headers: HeaderMap, Path(room): Path<String>) -> Response {
    let room = st.rooms.call_room(&room).await;
    if let Err(r) = crate::contacts_chat::require_owner(&st, &headers).await {
        return r;
    }
    let calls = st.rooms.calls();
    let Some(j) = calls.current(&room) else {
        return refuse_with(StatusCode::CONFLICT, "call.not_joined", "Join the call first.", json!({}));
    };
    match stop_share(&calls, &j).await {
        Some(s) => (StatusCode::OK, Json(json!({ "room": room, "stopped": hex::encode(s.0) }))).into_response(),
        // Nothing is live: the share already ended (the node ends it itself
        // when the share's frames socket closes, so an app that closes the
        // socket and then asks to stop finds none). Stopping what is already
        // stopped is done, not a conflict (Client 12-06: 409 call.no_share
        // 5 ms after the socket's close had ended the stream).
        None => (StatusCode::OK, Json(json!({ "room": room, "stopped": serde_json::Value::Null, "already_stopped": true }))).into_response(),
    }
}

async fn share_socket(
    State(st): State<ChatState>,
    headers: HeaderMap,
    Path(room): Path<String>,
    axum::extract::Query(q): axum::extract::Query<SocketQuery>,
    ws: WebSocketUpgrade,
) -> Response {
    let room = st.rooms.call_room(&room).await;
    if !origin_ok(&headers) {
        return refuse_with(
            StatusCode::FORBIDDEN,
            "call.cross_origin",
            "This call can only be opened from this device's own page.",
            json!({}),
        );
    }
    let ticketed = q
        .ticket
        .as_deref()
        .is_some_and(|t| spend_ticket(t, &share_ticket_room(&room)));
    if !ticketed {
        if let Err(r) = crate::contacts_chat::require_owner(&st, &headers).await {
            return r;
        }
    }
    let calls = st.rooms.calls();
    let Some(j) = calls.current(&room) else {
        return refuse_with(StatusCode::CONFLICT, "call.not_joined", "Join the call first.", json!({}));
    };
    let Some(stream) = *lock(&j.share) else {
        return refuse_with(StatusCode::CONFLICT, "call.no_share", "You aren't sharing your screen.", json!({}));
    };
    ws.on_upgrade(move |socket| share_pump(socket, calls, j, stream))
}

async fn share_pump(socket: WebSocket, calls: Arc<Calls>, j: Arc<Joined>, stream: StreamId) {
    use futures_util::{SinkExt, StreamExt};
    let (mut tx, mut rx) = socket.split();
    let ready = json!({ "type": "ready", "kind": "share", "stream_id": hex::encode(stream.0),
                        "frame_budget_bytes": frame_budget(true), "fragmenting": true });
    if tx.send(Message::Text(ready.to_string().into())).await.is_err() {
        let _ = stop_share(&calls, &j).await;
        return;
    }
    loop {
        let msg = tokio::select! {
            m = rx.next() => m,
            () = crate::node_control::stopping() => break,
        };
        let bytes = match msg {
            Some(Ok(Message::Binary(b))) => b,
            Some(Ok(Message::Close(_)) | Err(_)) | None => break,
            Some(Ok(_)) => continue,
        };
        if *lock(&j.share) != Some(stream) {
            break;
        }
        let refusal = match call_frames::decode_outgoing(&bytes) {
            Err(e) => Some(json!({ "type": "publish_refused", "reason": e.token() })),
            Ok(f) => calls
                .push_on(&j, stream, f.codec_id, f.layer, f.payload)
                .await
                .err()
                .map(|r| json!({ "type": "publish_refused", "reason": r })),
        };
        if let Some(r) = refusal {
            if tx.send(Message::Text(r.to_string().into())).await.is_err() {
                break;
            }
        }
    }
    if *lock(&j.share) == Some(stream) {
        let _ = stop_share(&calls, &j).await;
    }
}

#[derive(Deserialize, Default)]
struct DeclineBody {
    #[serde(default)]
    reason: Option<String>,
}

async fn decline(
    State(st): State<ChatState>,
    headers: HeaderMap,
    Path(room): Path<String>,
    body: Option<Json<DeclineBody>>,
) -> Response {
    let room = st.rooms.call_room(&room).await;
    let pen = match owner_pen(&st, &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let reason = body.and_then(|Json(b)| b.reason).unwrap_or_else(|| "declined".to_owned());
    if !crate::call_ring::DECLINE_REASONS.contains(&reason.as_str()) {
        return refuse_with(
            StatusCode::BAD_REQUEST,
            "call.decline_reason_unknown",
            "That isn't a reason for declining a call.",
            json!({ "accepted": crate::call_ring::DECLINE_REASONS }),
        );
    }
    match st.rooms.calls().decline(&room, &pen, &reason).await {
        Some(v) => (StatusCode::OK, Json(v)).into_response(),
        None => (StatusCode::OK, Json(json!({ "room": room, "declined": "not_ringing" }))).into_response(),
    }
}

/// `GET /v1/calls/joined`: the rooms this device has a call joined in, the
/// joins in flight and the incoming rings that are live
/// (`{"joined": [room…], "joining": n, "ringing": n}`), so a host can tell a
/// call before it sleeps. `ciris_server.calls_joined()` is `joined` plus
/// `joining`; `calls_ringing()` is `ringing`.
async fn joined_now(State(st): State<ChatState>, headers: HeaderMap) -> Response {
    if let Err(r) = crate::contacts_chat::require_owner(&st, &headers).await {
        return r;
    }
    let calls = st.rooms.calls();
    let mut joined = Vec::new();
    for r in calls.joined_rooms() {
        joined.push(st.rooms.shown_as(&r).await);
    }
    (
        StatusCode::OK,
        Json(json!({
            "joined": joined,
            "joining": calls.joining.load(Ordering::SeqCst),
            "ringing": calls.ring.live_count(),
        })),
    )
        .into_response()
}

async fn ringing_now(State(st): State<ChatState>, headers: HeaderMap) -> Response {
    let owner = match crate::contacts_chat::require_owner(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    (StatusCode::OK, Json(st.rooms.calls().ringing_shown(&owner.key_id).await)).into_response()
}

/// `GET /v1/calls/events`: SSE of `call_ringing`, `call_notice`,
/// `call_ring_ended`, and `call_live` / `call_over` for the owner's rooms. Opens with the rings live now (`event: ringing_now`);
/// a lagged reader is told to fetch `GET /v1/calls/ringing`. Ends when the
/// node begins to stop (0.5.256), so the read API's drain is not held.
async fn ring_events(State(st): State<ChatState>, headers: HeaderMap) -> Response {
    use axum::response::sse::{Event, KeepAlive, Sse};
    use futures_util::StreamExt;
    let owner = match crate::contacts_chat::require_owner(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let calls = st.rooms.calls();
    let now = calls.ringing_shown(&owner.key_id).await;
    let first = futures_util::stream::once(async move { Event::default().event("ringing_now").data(now.to_string()) });
    let rx = calls.ring_events();
    let namer = (Arc::clone(&calls), owner.key_id.clone());
    let live = futures_util::stream::unfold((rx, namer), |(mut rx, (namer, owner))| async move {
        let e = match rx.recv().await {
            Ok(mut v) => {
                namer.name_ring(&mut v);
                namer.under_the_chat(&mut v).await;
                namer.tell(&owner, &mut v).await;
                let ty = v["type"].as_str().unwrap_or("call").to_owned();
                Event::default().event(ty).data(v.to_string())
            }
            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => Event::default()
                .event("resync")
                .data(json!({ "fetch": "/v1/calls/ringing" }).to_string()),
            Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
        };
        Some((e, (rx, (namer, owner))))
    });
    // CSD-134 §2.3: `call_live {room, video, people}` / `call_over {room}`
    // for every room the owner is in, whether or not this device is in the
    // call, read every few seconds on this connection.
    let watch = call_room_watch(st.clone(), owner.key_id.clone());
    let live = futures_util::stream::select(Box::pin(live), Box::pin(watch)).take_until(Box::pin(crate::node_control::stopping()));
    Sse::new(first.chain(live).map(Ok::<Event, std::convert::Infallible>))
        .keep_alive(KeepAlive::new().interval(std::time::Duration::from_secs(15)))
        .into_response()
}

/// How often an events connection re-reads its rooms' calls.
const CALL_WATCH_EVERY: std::time::Duration = std::time::Duration::from_secs(5);

/// The `call_live` / `call_over` events of one events connection: every
/// [`CALL_WATCH_EVERY`], each room `person` is in is read
/// ([`Calls::call_summary`]); a room whose call went live (or changed video)
/// yields `call_live {room, video, people}`, one whose call ended
/// `call_over {room}`. The first read only seeds (the list already carries
/// the state).
fn call_room_watch(
    st: ChatState,
    person: String,
) -> impl futures_util::Stream<Item = axum::response::sse::Event> + Send {
    use axum::response::sse::Event;
    let state: (ChatState, String, HashMap<String, serde_json::Value>, bool, std::collections::VecDeque<Event>) =
        (st, person, HashMap::new(), false, std::collections::VecDeque::new());
    futures_util::stream::unfold(state, |(st, person, mut seen, mut seeded, mut queue)| async move {
        loop {
            if let Some(e) = queue.pop_front() {
                return Some((e, (st, person, seen, seeded, queue)));
            }
            if seeded {
                tokio::time::sleep(CALL_WATCH_EVERY).await;
            }
            let Ok(rooms) = st.rooms.rooms_of(&person).await else {
                seeded = true;
                continue;
            };
            let calls = st.rooms.calls();
            let mut now: HashMap<String, serde_json::Value> = HashMap::new();
            for r in &rooms {
                let c = calls.call_summary(r).await;
                if !c.is_null() {
                    // Under the one chat with that person (0.7.8).
                    now.entry(st.rooms.shown_as(&r.group).await).or_insert(c);
                }
            }
            if seeded {
                for (room, c) in &now {
                    let changed = seen.get(room).is_none_or(|was| was["video"] != c["video"]);
                    if changed {
                        queue.push_back(Event::default().event("call_live").data(
                            json!({"type": "call_live", "room": room, "video": c["video"], "people": c["people"]}).to_string(),
                        ));
                    }
                }
                for room in seen.keys() {
                    if !now.contains_key(room) {
                        queue.push_back(
                            Event::default().event("call_over").data(json!({"type": "call_over", "room": room}).to_string()),
                        );
                    }
                }
            }
            seen = now;
            seeded = true;
        }
    })
}

/// The member call routes, on the chat router's state.
pub(crate) fn routes() -> Router<ChatState> {
    Router::new()
        .route("/v1/chat/{room}/call", axum::routing::post(join).delete(leave).get(state))
        .route("/v1/chat/{room}/call/frames", axum::routing::get(frames_socket))
        .route("/v1/chat/{room}/call/layers", axum::routing::post(layers))
        .route("/v1/chat/{room}/call/shows", axum::routing::post(shows))
        .route("/v1/chat/{room}/call/stats", axum::routing::post(client_stats))
        .route("/v1/chat/{room}/call/numbers", axum::routing::get(numbers))
        .route("/v1/chat/{room}/call/relay", axum::routing::post(set_relay))
        .route("/v1/chat/{room}/call/share", axum::routing::post(share).delete(unshare))
        .route("/v1/chat/{room}/call/share/frames", axum::routing::get(share_socket))
        .route("/v1/chat/{room}/call/decline", axum::routing::post(decline))
        .route("/v1/calls/ringing", axum::routing::get(ringing_now))
        .route("/v1/calls/joined", axum::routing::get(joined_now))
        .route("/v1/calls/events", axum::routing::get(ring_events))
}

/// [`Calls::name_people`] over a lookup (room key → the person, when known).
fn name_people_with(v: &mut serde_json::Value, person_of: &dyn Fn(&str) -> Option<String>) {
    match v {
        serde_json::Value::Array(a) => a.iter_mut().for_each(|x| name_people_with(x, person_of)),
        serde_json::Value::Object(o) => {
            let member = o.get("member").and_then(|m| m.as_str()).map(str::to_owned);
            let keyed_by_person = member.is_none()
                && (o.contains_key("nodes") || o.contains_key("node"))
                && o.get("person").is_some_and(serde_json::Value::is_string);
            let room_key = match member {
                Some(m) => Some(m),
                None if keyed_by_person => {
                    let k = o.get("person").and_then(|p| p.as_str()).map(str::to_owned);
                    if let Some(k) = &k {
                        o.insert("room_key".into(), json!(k));
                    }
                    k
                }
                None => None,
            };
            if let Some(k) = room_key {
                match person_of(&k) {
                    Some(p) => {
                        o.insert("person".into(), json!(p));
                    }
                    None => {
                        o.remove("person");
                    }
                }
            }
            o.values_mut().for_each(|x| name_people_with(x, person_of));
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    /// A limit that is gone is told so, in a number an older app can read.
    /// "I am not in it" counts for the device that says it: a call this person's
    /// other device is in is not over because the friend is not in it.
    #[test]
    fn a_call_is_empty_when_all_said_so_or_nobody_objects() {
        let set = |k: &[&str]| k.iter().map(|s| (*s).to_owned()).collect::<BTreeSet<String>>();
        let ms = std::time::Duration::from_millis;
        let (both, own, none) = (set(&["friend", "own other"]), set(&["own other"]), set(&[]));
        assert!(!nobody_in_it(&none, &both, &own, None), "nobody has said anything");
        assert!(!nobody_in_it(&set(&["friend"]), &both, &own, Some(ms(200))), "the own other device may be in it");
        assert!(!nobody_in_it(&set(&["friend"]), &both, &own, Some(NOT_IN_SETTLES)), "it has not spoken: the whole probe");
        assert!(nobody_in_it(&set(&["friend"]), &both, &set(&["friend"]), Some(NOT_IN_SETTLES)), "come back into a call: only the friend was in it");
        assert!(nobody_in_it(&both, &both, &own, Some(ms(200))), "all have said so");
        let friends = set(&["phone", "laptop"]);
        assert!(!nobody_in_it(&set(&["phone"]), &friends, &none, Some(ms(200))), "the friend's laptop may be in it");
        assert!(nobody_in_it(&set(&["phone"]), &friends, &none, Some(NOT_IN_SETTLES)), "it is off");
        assert!(!nobody_in_it(&set(&["phone"]), &friends, &set(&["laptop"]), Some(NOT_IN_SETTLES)), "come back into a call the friend's laptop was in");
        assert!(nobody_in_it(&set(&["phone"]), &set(&["phone"]), &none, Some(ms(0))), "a chat with one device each: at once, as before");
    }

    #[test]
    fn a_bitrate_limit_comes_and_goes() {
        let v = super::target_bitrate(10_000_000);
        assert_eq!((v["bps"].as_i64(), v["limited"].as_bool()), (Some(10_000_000), Some(true)), "{v}");
        let v = super::target_bitrate(u64::MAX);
        assert_eq!((v["bps"].as_i64(), v["limited"].as_bool()), (Some(1_000_000_000), Some(false)), "{v}");
    }

    #[test]
    fn an_end_by_the_wire_is_told_by_name() {
        assert_eq!(super::end_of("call_not_let_in").0, "not_let_in");
        assert!(["call_end_host", "call_end_left", "call_end_backgrounded"].iter().all(|c| super::asked_for_here(c)));
        assert!(!["call_not_let_in", "call_group_left", "call_not_a_member", "call_group_stranded", "call_start_failed"].iter().any(|c| super::asked_for_here(c)));
        assert_eq!(super::end_of("call_group_left").0, "removed");
        assert_eq!(super::end_of("call_group_stranded").1, "call.end.start_a_new_call");
        assert_eq!(super::end_of("call_end_host").0, "hung_up");
    }

    #[test]
    fn people_are_named_only_when_known() {
        let who = |k: &str| (k == "rk-alice").then(|| "alice".to_owned());
        let mut v = json!({
            "type": "in_call",
            "me": { "node": "n0", "person": "rk-me" },
            "people": [
                { "person": "rk-alice", "nodes": ["n1"], "connected": true },
                { "person": "rk-bob", "nodes": ["n2"], "connected": false },
            ],
            "members": [{ "member": "rk-alice", "person": "rk-alice", "state": "ringing" },
                        { "member": "rk-bob", "person": "rk-bob", "state": "ringing" }],
            "by": { "member": "rk-bob", "node": "n2", "person": "rk-bob" },
            "attendees": ["rk-alice"],
        });
        super::name_people_with(&mut v, &who);
        assert_eq!(v["people"][0], json!({ "room_key": "rk-alice", "person": "alice", "nodes": ["n1"], "connected": true }));
        assert_eq!(v["people"][1], json!({ "room_key": "rk-bob", "nodes": ["n2"], "connected": false }));
        assert_eq!(v["me"], json!({ "node": "n0", "room_key": "rk-me" }));
        assert_eq!(v["members"][0], json!({ "member": "rk-alice", "person": "alice", "state": "ringing" }));
        assert_eq!(v["members"][1], json!({ "member": "rk-bob", "state": "ringing" }));
        assert_eq!(v["by"], json!({ "member": "rk-bob", "node": "n2" }));
        assert_eq!(v["attendees"], json!(["rk-alice"]));
    }

    use super::*;

    #[test]
    fn video_is_as_far_as_every_app_does_it_and_audio_any() {
        assert_eq!([0, 2, 3, 4, 9, usize::MAX].map(video_max_people), [2, 2, 3, 4, 4, 4], "between two always, among more than four never");
        let t = std::time::Instant::now();
        let mut since = None;
        let mut at = |people, own, others, now| {
            let v = video_among(people, own, others, &mut since, now);
            assert_eq!(v.people, people);
            (v.ok, v.most, if v.cause == VIDEO_DEVICE_LIMIT { "device" } else { "update" })
        };
        let (nobody, wait) = ((usize::MAX, true), VIDEO_WORD_WAIT);
        assert_eq!(at(1, None, nobody, t), (true, 2, "update"));
        assert!(at(2, Some(4), (usize::MAX, false), t + wait * 9).0, "two people, one with an older app");
        assert_eq!(at(3, None, (4, true), t), (false, 2, "update"), "this app is the older one: at once");
        // A third joins, whose word has not come yet.
        assert!(at(3, Some(4), (4, false), t).0);
        assert_eq!(at(3, Some(4), (4, true), t + wait / 2), (true, 4, "device"), "it came");
        assert!(at(4, Some(4), (4, false), t + wait).0, "the time counts anew for the fourth");
        assert_eq!(at(4, Some(4), (4, false), t + wait * 2), (false, 2, "update"), "who stays silent is an older one");
        assert_eq!(at(4, Some(4), (4, true), t + wait * 3), (true, 4, "device"));
        assert_eq!(at(4, Some(4), (3, true), t + wait * 3), (false, 3, "device"), "said: no waiting");
        assert_eq!(at(3, Some(4), (3, true), t + wait * 3), (true, 3, "device"));
        assert!(!at(5, Some(4), (4, true), t + wait * 3).0);
        // All say 2, and a third joins: the same reason before and after its word.
        assert_eq!(at(3, Some(2), (2, false), t + wait * 4), (false, 2, "device"));
        assert_eq!(at(3, Some(2), (2, true), t + wait * 4), (false, 2, "device"));
        assert_eq!(at(3, Some(4), (2, false), t + wait * 4), (false, 2, "device"), "another one has said 2");
    }

    #[test]
    fn a_client_names_left_or_backgrounded_and_never_lost() {
        assert_eq!(leave_reason(None), Some("left"));
        assert_eq!(leave_reason(Some("backgrounded")), Some("backgrounded"));
        assert_eq!(leave_reason(Some("lost")), None);
    }

    /// The app knows a person by their own name; the route knew only room keys and
    /// devices, and said yes to a name it had not understood.
    #[test]
    fn a_member_is_named_as_a_person_a_room_key_or_a_device() {
        let seats = [("n1", "rk-alice"), ("n2", "rk-alice"), ("n3", "rk-bob")].map(|(n, v)| (n.to_owned(), v.to_owned()));
        let who = |k: &str| (k == "rk-alice").then(|| "alice".to_owned());
        assert_eq!(devices_named(&seats, "alice", &who), ["n1", "n2"]);
        assert_eq!(devices_named(&seats, "rk-alice", &who), ["n1", "n2"]);
        assert_eq!(devices_named(&seats, "n2", &who), ["n2"]);
        assert_eq!(devices_named(&seats, "rk-bob", &who), ["n3"]);
        assert!(devices_named(&seats, "bob", &who).is_empty(), "nobody here has read whose key that is");
    }

    #[test]
    fn the_call_row_alert_reads_open_when_absent_or_unknown() {
        assert_eq!(Alert::of_row(None), Alert::Open);
        assert_eq!(Alert::of_row(Some("klaxon")), Alert::Open);
        assert_eq!(Alert::of_row(Some("ring")), Alert::Ring);
        assert_eq!(Alert::default_for(4), Alert::Ring);
        assert_eq!(Alert::default_for(5), Alert::Notify);
    }

    #[test]
    fn a_call_left_with_others_in_it_is_not_over() {
        assert!(!left_call_is_over("left", true), "the person pressing call again rejoins it");
        assert!(!left_call_is_over("backgrounded", true));
        assert!(left_call_is_over("left", false), "left empty: the next press opens a new call");
        assert!(left_call_is_over("replaced", true), "gave way to another call");
        assert!(left_call_is_over("empty", false));
        assert!(left_call_is_over("empty", true));
    }

    #[test]
    fn a_ring_message_round_trips_through_its_seal_plaintext() {
        let from = From { voice: "v".into(), key: Some("k".into()), kem: vec![1, 2] };
        for w in [
            crate::call_ring::Wire::Ring { room: "r".into(), call_id: [7; 32], video: true, since_ms: 5, alert: "ring".into() },
            crate::call_ring::Wire::End { room: "r".into(), call_id: [7; 32], why: "answered".into(), joined_by: Some("b".into()), joined_key: Some("b2".into()) },
            crate::call_ring::Wire::Decline { room: "r".into(), call_id: [7; 32], reason: "busy".into(), live_call: None },
            crate::call_ring::Wire::Decline { room: "r".into(), call_id: [7; 32], reason: "busy".into(), live_call: Some([8; 32]) },
        ] {
            let (back, f) = crate::call_ring::Wire::decode(&w.encode(&from)).unwrap();
            assert_eq!(back, w);
            assert_eq!(f, from);
        }
    }

    /// CIRISServer#1082: a give-way of a room as the node makes it, on a
    /// stand-in for the room's call: the stale call `1` is left at once, and
    /// the other call `2` is joined `gap` later. Says on `left` once the old
    /// call is left.
    fn give_way_of(
        ways: &Arc<GiveWays>,
        call: &Arc<StdMutex<Option<u8>>>,
        gap: std::time::Duration,
        left: tokio::sync::oneshot::Sender<()>,
    ) -> tokio::task::JoinHandle<()> {
        let (ways, call) = (Arc::clone(ways), Arc::clone(call));
        tokio::spawn(async move {
            let moving = ways.begin("r");
            *lock(&call) = None;
            let _ = left.send(());
            tokio::time::sleep(gap).await;
            *lock(&call) = Some(2);
            drop(moving);
        })
    }

    #[tokio::test]
    async fn a_join_answered_during_a_give_way_names_the_call_the_node_moves_to() {
        let ways = Arc::new(GiveWays::default());
        let call = Arc::new(StdMutex::new(Some(1u8)));
        let (tx, rx) = tokio::sync::oneshot::channel();
        let task = give_way_of(&ways, &call, std::time::Duration::from_millis(300), tx);
        rx.await.unwrap();
        // In the gap: the node is in no call, and a give-way is in flight.
        assert!(lock(&call).is_none());
        assert!(ways.in_flight("r"));
        let gave_way = ways.in_flight("r");
        let now = call_after_give_way(&ways, "r", GIVE_WAY_WAIT, || *lock(&call)).await;
        assert_eq!(now, Some(2), "the join waits the give-way out and answers the call the node is in then");
        assert!(!ways.in_flight("r"));
        task.await.unwrap();
        // The join had answered for the stale call: its answer is the other.
        let stale = hex::encode([1u8; 32]);
        assert_eq!(join_answer(Some(&stale), Some(&[2u8; 32]), gave_way), JoinAnswer::TheCallNow);
        assert_eq!(join_answer(Some(&stale), Some(&[1u8; 32]), gave_way), JoinAnswer::AsJoined);
        // The other call could not be joined: no answer for a call that is over.
        assert_eq!(join_answer(Some(&stale), None, true), JoinAnswer::GaveWayAndLost);
        // The person left while the join answered, no give-way: as before.
        assert_eq!(join_answer(Some(&stale), None, false), JoinAnswer::AsJoined);
    }

    #[tokio::test]
    async fn a_frames_socket_opened_in_a_give_way_opens_on_the_new_call() {
        let ways = Arc::new(GiveWays::default());
        let call = Arc::new(StdMutex::new(Some(1u8)));
        let (tx, rx) = tokio::sync::oneshot::channel();
        // The longest gap in the harness records was 560 ms.
        let task = give_way_of(&ways, &call, std::time::Duration::from_millis(560), tx);
        rx.await.unwrap();
        assert!(lock(&call).is_none(), "the socket opens in the gap");
        let t = std::time::Instant::now();
        let opened_on = call_after_give_way(&ways, "r", SOCKET_GIVE_WAY_WAIT, || *lock(&call)).await;
        assert_eq!(opened_on, Some(2), "not refused call.not_joined: it opens on the call the node joined");
        assert!(t.elapsed() < SOCKET_GIVE_WAY_WAIT);
        task.await.unwrap();
        // Another room's give-way holds nobody here.
        let _other = ways.begin("elsewhere");
        let t = std::time::Instant::now();
        assert_eq!(call_after_give_way(&ways, "r", SOCKET_GIVE_WAY_WAIT, || *lock(&call)).await, Some(2));
        assert!(t.elapsed() < std::time::Duration::from_millis(200));
    }

    #[tokio::test]
    async fn a_give_way_that_does_not_finish_holds_the_socket_only_to_its_bound() {
        let ways = GiveWays::default();
        let stuck = ways.begin("r");
        let t = std::time::Instant::now();
        let bound = std::time::Duration::from_millis(150);
        assert!(!ways.through("r", bound).await);
        assert!(t.elapsed() >= bound);
        // No call after the bound: the refusal is a real one.
        assert_eq!(call_after_give_way(&ways, "r", bound, || None::<u8>).await, None);
        // Two give-ways in one room: in flight until both are through.
        let second = ways.begin("r");
        drop(stuck);
        assert!(ways.in_flight("r"));
        drop(second);
        assert!(!ways.in_flight("r"));
        assert!(ways.through("r", bound).await);
    }

    /// The stranded rule, step by step from a join begun at `t0`.
    fn strand(s: &mut StrandedState, input: StrandedInput, leg_up: bool, at_ms: u64, t0: std::time::Instant) -> StrandedSay {
        stranded_step(s, input, leg_up, t0 + std::time::Duration::from_millis(at_ms))
    }

    #[test]
    fn a_stranded_before_the_join_completes_and_a_leg_within_the_wait_says_nothing() {
        let t0 = std::time::Instant::now();
        let mut s = StrandedState::new(t0);
        // Edge's clock ran from the press: Stranded at 5 s, let in at 6.8 s.
        assert_eq!(strand(&mut s, StrandedInput::Stranded, false, 5_000, t0), StrandedSay::Held);
        assert_eq!(strand(&mut s, StrandedInput::JoinComplete, false, 6_800, t0), StrandedSay::Nothing);
        assert_eq!(s.waited_ms(t0 + std::time::Duration::from_secs(60)), 6_800);
        assert_eq!(strand(&mut s, StrandedInput::LegUp, true, 7_500, t0), StrandedSay::DroppedHeld);
        assert_eq!(strand(&mut s, StrandedInput::Tick, true, 11_800, t0), StrandedSay::Nothing);
        // Nothing went out, so nothing is taken back.
        assert_eq!(strand(&mut s, StrandedInput::LegUp, true, 12_000, t0), StrandedSay::Nothing);
        // A leg already up at completion drops it there.
        let mut s = StrandedState::new(t0);
        assert_eq!(strand(&mut s, StrandedInput::Stranded, false, 5_000, t0), StrandedSay::Held);
        assert_eq!(strand(&mut s, StrandedInput::JoinComplete, true, 6_000, t0), StrandedSay::DroppedHeld);
        assert_eq!(strand(&mut s, StrandedInput::Tick, false, 11_000, t0), StrandedSay::Nothing);
    }

    #[test]
    fn a_held_stranded_goes_out_once_no_leg_came_up_for_the_wait_after_the_join() {
        let t0 = std::time::Instant::now();
        let mut s = StrandedState::new(t0);
        assert_eq!(strand(&mut s, StrandedInput::Stranded, false, 5_000, t0), StrandedSay::Held);
        assert_eq!(strand(&mut s, StrandedInput::JoinComplete, false, 6_800, t0), StrandedSay::Nothing);
        // Early: not yet.
        assert_eq!(strand(&mut s, StrandedInput::Tick, false, 9_000, t0), StrandedSay::Nothing);
        assert_eq!(strand(&mut s, StrandedInput::Tick, false, 11_800, t0), StrandedSay::Stranded { held: true });
        // Once.
        assert_eq!(strand(&mut s, StrandedInput::Tick, false, 12_000, t0), StrandedSay::Nothing);
        assert_eq!(strand(&mut s, StrandedInput::LegUp, true, 20_000, t0), StrandedSay::StrandedOver);
    }

    #[test]
    fn a_stranded_after_the_join_goes_out_at_once_and_a_leg_takes_it_back() {
        let t0 = std::time::Instant::now();
        let mut s = StrandedState::new(t0);
        assert_eq!(strand(&mut s, StrandedInput::JoinComplete, false, 100, t0), StrandedSay::Nothing);
        assert_eq!(strand(&mut s, StrandedInput::Stranded, false, 5_100, t0), StrandedSay::Stranded { held: false });
        assert_eq!(strand(&mut s, StrandedInput::LegUp, true, 8_000, t0), StrandedSay::StrandedOver);
        // A leg again, no stranded between: no second take-back.
        assert_eq!(strand(&mut s, StrandedInput::LegUp, true, 9_000, t0), StrandedSay::Nothing);
        // A second spell after the take-back goes out again, and is taken back again.
        assert_eq!(strand(&mut s, StrandedInput::Stranded, false, 30_000, t0), StrandedSay::Stranded { held: false });
        assert_eq!(strand(&mut s, StrandedInput::LegUp, true, 31_000, t0), StrandedSay::StrandedOver);
        // The join completing twice changes nothing.
        assert_eq!(strand(&mut s, StrandedInput::JoinComplete, false, 32_000, t0), StrandedSay::Nothing);
    }

    /// The opener of 2026-12-28: in its own call at once, somebody answers 16 s
    /// later and is let in slowly. Edge says `Stranded` 5 s after they were named.
    #[test]
    fn nothing_is_lost_while_somebody_is_still_on_the_way_in() {
        use super::{stranded_wait, StrandedInput as I, StrandedSay as S, StrandedState, FIRST_LEG_WITHIN};
        let t0 = std::time::Instant::now();
        let at = |ms: u64| t0 + std::time::Duration::from_millis(ms);
        let answered = 16_000;
        let begin = || {
            let mut s = StrandedState::new(t0);
            strand(&mut s, I::JoinComplete, false, 0, t0);
            assert_eq!(strand(&mut s, I::Coming, false, answered, t0), S::Nothing);
            assert_eq!(strand(&mut s, I::Stranded, false, 21_300, t0), S::Held);
            s
        };
        // The leg comes 30 s after the answer: never a word.
        let mut s = begin();
        let wait = stranded_wait(&mut s, at(21_300)).expect("one wait");
        assert_eq!(at(21_300) + wait, at(answered) + FIRST_LEG_WITHIN);
        assert_eq!(strand(&mut s, I::LegUp, true, 46_000, t0), S::DroppedHeld);
        assert_eq!(strand(&mut s, I::Tick, true, 56_000, t0), S::Nothing);
        // From then on a lost leg is said at once, also while a third one comes in.
        assert_eq!(strand(&mut s, I::Coming, false, 60_000, t0), S::Nothing);
        assert_eq!(strand(&mut s, I::Stranded, false, 70_000, t0), S::Stranded { held: false });
        // No leg at all: said when the time for the first one is over.
        let mut s = begin();
        assert!(stranded_wait(&mut s, at(21_300)).is_some());
        assert_eq!(strand(&mut s, I::Tick, false, answered + 40_000, t0), S::Stranded { held: true });
        // A second one answers meanwhile: their time counts, with a new wait.
        let mut s = begin();
        assert!(stranded_wait(&mut s, at(21_300)).is_some());
        strand(&mut s, I::Coming, false, 50_000, t0);
        assert_eq!(strand(&mut s, I::Tick, false, answered + 40_000, t0), S::Nothing);
        assert_eq!(stranded_wait(&mut s, at(answered + 40_000)), Some(std::time::Duration::from_millis(34_000)));
    }

    /// "Rejoin" is a leave and a join within a moment.
    #[test]
    fn whoever_joins_again_at_once_is_coming_back() {
        use super::{LeftIn, COMING_BACK, HEARD_WITHIN};
        let t0 = std::time::Instant::now();
        let secs = std::time::Duration::from_secs;
        let left = |heard| LeftIn { call_id: [1; 32], at: t0 + secs(50), others: ["bob".to_owned()].into(), row: None, linked: false, heard };
        let l = left(t0 + secs(45));
        assert!(l.still(l.at, false));
        assert!(l.still(l.at + COMING_BACK, false));
        assert!(!l.still(l.at + COMING_BACK + secs(1), false), "later the others are asked first");
        assert!(!l.still(l.at, true), "that call is over");
        // Pressed again and again, and nobody was heard of for a minute.
        let l = left(t0);
        assert!(l.still(t0 + HEARD_WITHIN, false));
        assert!(!l.still(t0 + HEARD_WITHIN + secs(1), false));
    }

    #[test]
    fn a_stranded_soon_after_the_let_in_is_held_to_five_seconds_after_it() {
        let t0 = std::time::Instant::now();
        let at = |ms: u64| t0 + std::time::Duration::from_millis(ms);
        // Let in at 4.5 s, edge raises Stranded at 5.0 s, the leg comes at 5.2 s.
        let mut s = StrandedState::new(t0);
        assert_eq!(strand(&mut s, StrandedInput::JoinComplete, false, 4_500, t0), StrandedSay::Nothing);
        assert_eq!(stranded_wait(&mut s, at(4_500)), None, "nothing held: no wait");
        assert_eq!(strand(&mut s, StrandedInput::Stranded, false, 5_000, t0), StrandedSay::Held);
        assert_eq!(stranded_wait(&mut s, at(5_000)), Some(std::time::Duration::from_millis(4_500)));
        assert_eq!(stranded_wait(&mut s, at(5_000)), None, "one wait task at a time");
        assert_eq!(strand(&mut s, StrandedInput::LegUp, true, 5_200, t0), StrandedSay::DroppedHeld);
        assert_eq!(strand(&mut s, StrandedInput::Tick, true, 9_500, t0), StrandedSay::Nothing);
        assert!(!s.sent, "nothing went on the socket");
        // Same, and no leg: one `stranded` at completion + 5 s.
        let mut s = StrandedState::new(t0);
        assert_eq!(strand(&mut s, StrandedInput::JoinComplete, false, 4_500, t0), StrandedSay::Nothing);
        assert_eq!(strand(&mut s, StrandedInput::Stranded, false, 5_000, t0), StrandedSay::Held);
        assert!(stranded_wait(&mut s, at(5_000)).is_some());
        assert_eq!(strand(&mut s, StrandedInput::Tick, false, 9_500, t0), StrandedSay::Stranded { held: true });
        assert_eq!(stranded_wait(&mut s, at(9_500)), None);
        assert_eq!(strand(&mut s, StrandedInput::Tick, false, 9_600, t0), StrandedSay::Nothing);
        // A Stranded 6 s after the let-in goes out at once.
        let mut s = StrandedState::new(t0);
        assert_eq!(strand(&mut s, StrandedInput::JoinComplete, false, 1_000, t0), StrandedSay::Nothing);
        assert_eq!(strand(&mut s, StrandedInput::Stranded, false, 7_000, t0), StrandedSay::Stranded { held: false });
        assert_eq!(stranded_wait(&mut s, at(7_000)), None);
        // The wait started at completion for one held before it: the full 5 s.
        let mut s = StrandedState::new(t0);
        assert_eq!(strand(&mut s, StrandedInput::Stranded, false, 5_000, t0), StrandedSay::Held);
        assert_eq!(stranded_wait(&mut s, at(5_000)), None, "not let in yet: no wait");
        assert_eq!(strand(&mut s, StrandedInput::JoinComplete, false, 6_800, t0), StrandedSay::Nothing);
        assert_eq!(stranded_wait(&mut s, at(6_800)), Some(STRANDED_AFTER_JOIN));
    }

    #[test]
    fn stranded_over_never_goes_out_without_a_stranded() {
        let t0 = std::time::Instant::now();
        let mut s = StrandedState::new(t0);
        assert_eq!(strand(&mut s, StrandedInput::LegUp, true, 100, t0), StrandedSay::Nothing);
        assert_eq!(strand(&mut s, StrandedInput::JoinComplete, true, 200, t0), StrandedSay::Nothing);
        assert_eq!(strand(&mut s, StrandedInput::LegUp, true, 300, t0), StrandedSay::Nothing);
        assert_eq!(strand(&mut s, StrandedInput::Tick, false, 6_000, t0), StrandedSay::Nothing);
        assert!(!s.sent);
    }

    #[test]
    fn a_stranded_over_replaces_an_unread_stranded_and_a_later_stranded_still_goes_out() {
        let b = EventBox::default();
        b.put(Some("stranded".into()), json!({ "type": "stranded" }));
        b.put(Some("stranded".into()), json!({ "type": "stranded_over" }));
        let q: Vec<String> = lock(&b.waiting).iter().map(|e| e.v["type"].as_str().unwrap_or_default().to_owned()).collect();
        assert_eq!(q, vec!["stranded_over".to_owned()], "the client never draws the line");
        // Read, then a new spell.
        let _ = lock(&b.waiting).pop_front();
        b.put(Some("stranded".into()), json!({ "type": "stranded" }));
        let q: Vec<String> = lock(&b.waiting).iter().map(|e| e.v["type"].as_str().unwrap_or_default().to_owned()).collect();
        assert_eq!(q, vec!["stranded".to_owned()]);
    }
}
