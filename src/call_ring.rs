//! **Ringing** (0.5.255, restored at 0.6 rev 7 on edge 47): when someone
//! starts a call in a room with no call live, every other member is told,
//! and the person's app rings while it is running.
//!
//! Ringing is **transient call control, never a row** (the Constitution's
//! reading, 2026-11-27): nothing folds over a ring, a decline or a timeout.
//! On edge 47 (the rulings of 2026-11-30, final at rev 8):
//! 1. a ring is a SEALED ENVELOPE (`MeshHandle::send_sealed`, scope
//!    `RoomBody`: never accepted from a stranger, never held) addressed to
//!    the ROOM KEY of every device of each other member (never an identity:
//!    a person with a phone and a computer is rung on both), sealed exactly as a room wrap is: HPKE base mode, X-Wing /
//!    HKDF-SHA256 / AES-256-GCM, to the recipient room key's
//!    `kem_xwing_pubkey`, info `CEG-room-wrap/2` (`ROOM_WRAP_INFO`), EMPTY
//!    aad, with a short ttl ([`RING_TTL_S`]). The sealed map carries no
//!    `dek`. It is never a row; a missed ring is a notice on the device;
//! 2. inside the seal, one CDE map [`Wire`]: `v`, `op` (`ring|end|decline`),
//!    `room`, `call_id`, `from_voice`, `from_key?` (the sending device's own
//!    room key), `from_kem`; a ring adds `video`, `since_ms`, `alert`; an end
//!    adds `why`, `joined_by?` (the answering voice) and `joined_key?` (its
//!    device's room key); a decline adds `reason` and `live_call?`. No node is
//!    named in it;
//! 2a. A RING AUTHENTICATES NOTHING. It is never trusted for identity and
//!    never read for a node: the node a room key runs on is only the one the
//!    room's own owner binding of that key names, for a key the room seats
//!    now ([`crate::room_binding::nodes_in_room`]);
//! 3. a receiver opens it only with a voice it holds in that room, and drops
//!    a ring whose sender's voice is not on the room's roster as held here
//!    (a ring never tells a non-member a room or a call exists);
//! 4. a receiver rate bounds how often one voice can ring this node;
//! 5. a decline's reason is the closed pair `declined | busy`.
//!
//! A member already in a call in the room that hears a ring for ANOTHER call
//! id of the room (the caller left the call and opened a new one, or the
//! caller had declined it) answers `decline {reason: busy, live_call}`, naming
//! the call it is in. A caller that opened the rung call and nobody answered
//! leaves it, withdraws its row and joins the live call. An older node reads
//! the same message as a plain busy (the decoder reads known keys only).
//!
//! The call ROW (`chat:call:v1`, see [`crate::call_routes`]) is what makes a
//! call visible in the room; the ring is only the alert.
//!
//! What 0.5 had and 47 has not: edge's opaque request/response is gone, so a
//! ring is not answered. The caller reads its envelope's outcome
//! (`delivered` → `ringing`, `no_route` → `unreachable`); `in_call`,
//! `refused` (403/429) are no longer known to the caller.
//!
//! An `end {why: "answered", joined_by, joined_key}` goes both ways: the
//! callee sends it to the caller's device when it answers, and the caller
//! sends it to every device it rang when the ring is over. A device whose
//! person answered on another one reads it as `answered_elsewhere`. What a
//! person declines on one device stops their others.
//!
//! Locally, `GET /v1/calls/events` (SSE) carries `call_ringing`, `call_notice`
//! and `call_ring_ended`; `GET /v1/calls/ringing` lists the rings live now;
//! `POST /v1/chat/{room}/call/decline {reason}` declines. The caller's frames
//! socket gets `ringing {members}`, `declined`, `no_answer`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use ciris_edge::mesh::frame::SealedScope;
use ciris_edge::rooms::keys::{RecipientKey, Rooms};
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::room::ROOM_WRAP_INFO;
use serde_json::json;

use crate::call_routes::Calls;
use crate::rooms::SeatedDevice;
use crate::video_limits::Show;
use crate::which_call::{which, Does, Heard, Here, LET_IN_ASKS, LET_IN_WITHIN};

/// A ring envelope's ttl, seconds.
pub const RING_TTL_S: u32 = 45;
/// How long a call rings before the caller is told `no_answer` and the call
/// is left.
pub const RING_TIMEOUT: Duration = Duration::from_secs(45);
/// A rung member whose ring envelope was not delivered (`no_route`,
/// `expired`) is rung again this often while the ring lasts, a new envelope
/// each time. A ring is a `RoomBody` envelope, which the mail layer never
/// holds for an absent recipient, so the caller retries it here. Spaced so
/// that the first ring and every retry within [`RING_TIMEOUT`] stay within
/// the receiver's [`RATE_MAX`] per [`RATE_WINDOW`].
pub const RING_RETRY_EVERY: Duration = Duration::from_secs(9);
/// Why a ring ended with nobody in the call, as the caller's socket's
/// `no_answer {why}` says it: every member declined, the ring ran out, or
/// the ring ran out with a member it never reached.
pub const NO_ANSWER_WHYS: [&str; 3] = ["declined", "timeout", "unreachable"];
/// A receiver drops a ring it heard no end for after this long.
pub const RING_STALE_AFTER: Duration = Duration::from_secs(60);
/// How long a media leg to a rung member's node must be up before the leg
/// alone reads as that member's answer. A member in ANOTHER call of the room
/// also brings a leg up (edge's call is per room; no leg event names a call
/// id), and says so with `decline {busy, live_call}` within this time.
pub const LEG_ANSWER_GRACE: Duration = Duration::from_secs(3);
/// An answer, a decline or an end the mesh had no route for is sent again
/// this often, for this long (a ring lasts no longer).
const WORD_RETRY_EVERY: Duration = Duration::from_secs(2);
/// A word the other node refused for its rate is sent again this much later:
/// edge names no end of its window (60 s), and a word sent every 2 s into a
/// spent budget is refused each time.
const WORD_RATE_WAIT: Duration = Duration::from_secs(10);
const WORD_RETRY_FOR: Duration = RING_TIMEOUT;
/// How many more copies of a word go out, [`WORD_RETRY_EVERY`] apart, when
/// "delivered" may mean another device took it ([`taken_by_another`]).
const WORD_COPIES: u8 = 4;
/// A ring for a call that ended here this long ago or less is a copy that was
/// still under way, not a new ring.
const LATE_COPY: Duration = Duration::from_secs(5);
/// So many entries of another device's `shows` are read.
const SHOWS_READ: usize = 16;
/// At most this many rings from one voice per [`RATE_WINDOW`].
pub const RATE_MAX: usize = 6;
/// The receiver rate's window.
pub const RATE_WINDOW: Duration = Duration::from_secs(60);

/// The decline reasons a client may give.
pub const DECLINE_REASONS: [&str; 2] = ["declined", "busy"];
/// The word a device in no call answers an ask who is in a call with
/// (`Calls::ask_who_is_in`): it is not in that one. Until 3.2 only in a room of two;
/// in a larger one silence was all there was, and whoever called again right after
/// everybody had hung up sat in the old call while nothing rang (CIRISServer#935).
pub const NOT_IN: &str = "not_in";
/// Why a ring ended, as the callee's events say it.
pub const END_WHYS: [&str; 5] = [
    "answered",
    "answered_elsewhere",
    "declined",
    "cancelled",
    "timeout",
];

/// How a call's opener alerts the room (Eric 2026-11-27). The opener sets it
/// on the call row's sealed map (`alert`); an absent or unknown word reads
/// `open`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alert {
    /// The call is just there; members learn of it from the call row.
    Open,
    /// A notice, with no ring, no decline and no timeout.
    Notify,
    /// The full ring: decline (declined|busy), timeout, answered elsewhere.
    Ring,
}

impl Alert {
    /// `open`, `notify` or `ring`.
    #[must_use]
    pub const fn token(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Notify => "notify",
            Self::Ring => "ring",
        }
    }

    /// From a client's word; `None` for a word that is not one of the three.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "open" => Some(Self::Open),
            "notify" => Some(Self::Notify),
            "ring" => Some(Self::Ring),
            _ => None,
        }
    }

    /// The call row's reading: absent or unknown is `open`.
    #[must_use]
    pub fn of_row(s: Option<&str>) -> Self {
        s.and_then(Self::parse).unwrap_or(Self::Open)
    }

    /// The mode when the client names none: ring a room of at most
    /// [`crate::call_routes::CALL_MAX_PEOPLE`] people, notify a bigger one.
    #[must_use]
    pub fn default_for(people_in_room: usize) -> Self {
        if people_in_room <= crate::call_routes::most_people(crate::call_routes::CALL_MAX_PEOPLE) {
            Self::Ring
        } else {
            Self::Notify
        }
    }
}

/// One ring message inside the seal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Wire {
    /// Caller → each other member's voice.
    Ring {
        room: String,
        call_id: [u8; 32],
        video: bool,
        since_ms: i64,
        /// `ring` or `notify` (`open` is never sent).
        alert: String,
    },
    /// Caller → each rung voice when the ring is over; callee → caller's
    /// device when it answers (`why: answered`, `joined_by` the answering
    /// voice, `joined_key` the room key of the device that answered).
    End {
        room: String,
        call_id: [u8; 32],
        why: String,
        joined_by: Option<String>,
        joined_key: Option<String>,
    },
    /// Callee → the caller's voice. `live_call`: the callee is in another
    /// call of the room, this one (an older node never sends it and never
    /// reads it).
    Decline {
        room: String,
        call_id: [u8; 32],
        reason: String,
        live_call: Option<[u8; 32]>,
    },
    /// To every other device in the call: what the app of this one can show
    /// ([`crate::video_limits`]), and when it said so by this device's clock. A
    /// node before 0.7.10 does not know the word and drops it.
    Shows {
        room: String,
        call_id: [u8; 32],
        at_ms: u64,
        /// `None`: the app has not said it. Sent all the same: the word itself
        /// says that this node is no older one ([`crate::call_older`]).
        shows: Option<Vec<Show>>,
        /// With how many people this device's app does video; `None`: it has
        /// not said it.
        people: Option<usize>,
    },
}

/// Who a ring message says sent it: a voice in the room, the room key of the
/// person's device it came from, and that key's X-Wing key (so the receiver
/// can answer). Claimed, never authenticated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct From {
    pub voice: String,
    /// The device's room key. An app before 0.7.2 names none.
    pub key: Option<String>,
    pub kem: Vec<u8>,
}

impl From {
    /// The room key an answer is sealed to: the device's, where it named one.
    #[must_use]
    pub fn address(&self) -> &str {
        self.key.as_deref().unwrap_or(&self.voice)
    }
}

fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}

fn text_of(v: &Value, k: &str) -> Option<String> {
    v.get_text(k).and_then(Value::as_text).map(str::to_owned)
}

fn id_of(v: &Value) -> Option<[u8; 32]> {
    v.get_text("call_id")?.as_bytes()?.try_into().ok()
}

impl Wire {
    /// The room it is about.
    #[must_use]
    pub fn room(&self) -> &str {
        match self {
            Self::Ring { room, .. } | Self::End { room, .. } | Self::Decline { room, .. } | Self::Shows { room, .. } => room,
        }
    }

    /// The sealed plaintext: a CDE map.
    #[must_use]
    pub fn encode(&self, from: &From) -> Vec<u8> {
        let mut m: Vec<(&str, Value)> = vec![
            ("v", Value::Uint(1)),
            ("from_voice", t(&from.voice)),
            ("from_kem", Value::Bytes(from.kem.clone())),
        ];
        if let Some(k) = &from.key {
            m.push(("from_key", t(k)));
        }
        match self {
            Self::Ring {
                room,
                call_id,
                video,
                since_ms,
                alert,
            } => m.extend([
                ("op", t("ring")),
                ("room", t(room)),
                ("call_id", Value::Bytes(call_id.to_vec())),
                ("video", Value::Bool(*video)),
                ("since_ms", Value::Uint(u64::try_from(*since_ms).unwrap_or(0))),
                ("alert", t(alert)),
            ]),
            Self::End {
                room,
                call_id,
                why,
                joined_by,
                joined_key,
            } => {
                m.extend([
                    ("op", t("end")),
                    ("room", t(room)),
                    ("call_id", Value::Bytes(call_id.to_vec())),
                    ("why", t(why)),
                ]);
                if let Some(j) = joined_by {
                    m.push(("joined_by", t(j)));
                }
                if let Some(k) = joined_key {
                    m.push(("joined_key", t(k)));
                }
            }
            Self::Decline {
                room,
                call_id,
                reason,
                live_call,
            } => {
                m.extend([
                    ("op", t("decline")),
                    ("room", t(room)),
                    ("call_id", Value::Bytes(call_id.to_vec())),
                    ("reason", t(reason)),
                ]);
                if let Some(l) = live_call {
                    m.push(("live_call", Value::Bytes(l.to_vec())));
                }
            }
            Self::Shows { room, call_id, at_ms, shows, people } => {
                let each = |s: &Show| crate::rooms::map(vec![("codec", t(s.codec)), ("max_height", Value::Uint(s.max_height.into()))]);
                m.extend([
                    ("op", t("shows")),
                    ("room", t(room)),
                    ("call_id", Value::Bytes(call_id.to_vec())),
                    ("at_ms", Value::Uint(*at_ms)),
                    ("shows", shows.as_ref().map_or(Value::Null, |s| Value::Array(s.iter().map(each).collect()))),
                    ("video_people", people.and_then(|n| u64::try_from(n).ok()).map_or(Value::Null, Value::Uint)),
                ]);
            }
        }
        cde::encode(&crate::rooms::map(m))
    }

    /// Read a sealed plaintext.
    #[must_use]
    pub fn decode(pt: &[u8]) -> Option<(Self, From)> {
        let v = cde::decode(pt).ok()?;
        if v.get_text("v").and_then(Value::as_u64) != Some(1) {
            return None;
        }
        // A wrap's map (it carries `dek`) is never a ring.
        if v.get_text("dek").is_some() {
            return None;
        }
        let from = From {
            voice: text_of(&v, "from_voice")?,
            key: text_of(&v, "from_key"),
            kem: v.get_text("from_kem")?.as_bytes()?.to_vec(),
        };
        let room = text_of(&v, "room")?;
        let call_id = id_of(&v)?;
        let w = match text_of(&v, "op")?.as_str() {
            "ring" => Self::Ring {
                room,
                call_id,
                video: matches!(v.get_text("video"), Some(Value::Bool(true))),
                since_ms: v
                    .get_text("since_ms")
                    .and_then(Value::as_u64)
                    .and_then(|x| i64::try_from(x).ok())
                    .unwrap_or(0),
                alert: text_of(&v, "alert").unwrap_or_else(|| "ring".into()),
            },
            "end" => Self::End {
                room,
                call_id,
                why: text_of(&v, "why").unwrap_or_else(|| "cancelled".into()),
                joined_by: text_of(&v, "joined_by"),
                joined_key: text_of(&v, "joined_key"),
            },
            "decline" => Self::Decline {
                room,
                call_id,
                reason: text_of(&v, "reason").unwrap_or_else(|| "declined".into()),
                live_call: v
                    .get_text("live_call")
                    .and_then(Value::as_bytes)
                    .and_then(|b| b.try_into().ok()),
            },
            "shows" => {
                let each = |s: &Value| Show::new(&text_of(s, "codec")?, s.get_text("max_height")?.as_u64()?);
                let shows = match v.get_text("shows")? {
                    Value::Array(said) => Some(Show::tidy(said.iter().take(SHOWS_READ).filter_map(each))),
                    Value::Null => None,
                    _ => return None,
                };
                Self::Shows {
                    room,
                    call_id,
                    at_ms: v.get_text("at_ms").and_then(Value::as_u64)?,
                    shows,
                    people: v
                        .get_text("video_people")
                        .and_then(Value::as_u64)
                        .and_then(|n| usize::try_from(n).ok()),
                }
            }
            _ => return None,
        };
        Some((w, from))
    }
}

/// A ring this node is hearing now.
#[derive(Debug, Clone)]
pub(crate) struct Incoming {
    pub(crate) call_id: [u8; 32],
    pub(crate) caller: From,
    /// The caller's node, only by the room's own rows about the room key it
    /// rang with (never from the ring).
    pub(crate) node: Option<String>,
    video: bool,
    since_ms: i64,
    heard: Instant,
}

impl Incoming {
    /// When its caller called, by the caller's clock.
    pub(crate) fn since_ms(&self) -> u64 {
        u64::try_from(self.since_ms).unwrap_or(0)
    }

    /// When this device heard it last.
    pub(crate) fn heard(&self) -> Instant {
        self.heard
    }
}

/// Another call of the room than the one this node waits at, and who named it.
#[derive(Debug, Clone)]
pub(crate) struct Instead {
    pub(crate) to: [u8; 32],
    from: From,
    node: Option<String>,
    video: bool,
    since_ms: i64,
}

/// A ring this node is making: who it rang and how each answered.
#[derive(Debug, Default)]
pub(crate) struct Outgoing {
    call_id: [u8; 32],
    /// The rung devices, by room key.
    targets: HashMap<String, Target>,
    over: bool,
    /// The voice that answered, and the room key of the device it did on.
    answered_by: Option<(String, Option<String>)>,
    /// Rung voices that said they are in another call of the room: a leg to
    /// their node is not an answer.
    elsewhere: HashSet<String>,
}

/// One rung device.
#[derive(Debug, Clone)]
pub(crate) struct Target {
    voice: String,
    /// `ringing | busy | declined | unreachable`.
    state: &'static str,
    /// The envelope that carried the ring.
    id: [u8; 16],
}

/// How a ring stands with each PERSON: ringing while any of their devices
/// rings; what they said once they said it (on one device, for all);
/// unreachable only when no device was reached.
fn by_person<'a>(targets: impl Iterator<Item = &'a Target>) -> BTreeMap<String, &'static str> {
    fn weight(s: &str) -> u8 {
        match s {
            "ringing" => 3,
            "declined" => 2,
            "busy" => 1,
            _ => 0,
        }
    }
    let mut out: BTreeMap<String, &'static str> = BTreeMap::new();
    for t in targets {
        let e = out.entry(t.voice.clone()).or_insert(t.state);
        if weight(t.state) > weight(e) {
            *e = t.state;
        }
    }
    out
}

/// **Whether mail for the room key `key` can be taken by another device than
/// the one it is sealed to**, so that "delivered" does not say who has it.
///
/// A person's FIRST device's room key is also the person's voice in the room,
/// and mail for the voice is every device's: a later device answers for that
/// id at the mailbox as well. A ring sealed to the first device reached only
/// the second while the first had no link; the second could not open it, its
/// mailbox had acknowledged it, and the caller never sent it again (Agent's
/// slow line, 2026-12-25: 3 of 6 calls never rang). In short: a phone briefly
/// out of reach never rang while the person's laptop was on.
fn taken_by_another(key: &str, seated: &[SeatedDevice]) -> bool {
    seated.iter().any(|d| d.voice == key && d.key != key)
}

/// Whether an `end {answered}` from `from` is about the device that sent it. One
/// that names no device is an older node's own answer.
fn speaks_of_itself(from: &From, joined_by: Option<&str>, joined_key: Option<&str>) -> bool {
    match (joined_key, from.key.as_deref()) {
        (Some(joined), Some(own)) => joined == own,
        _ => joined_by.is_none_or(|v| v == from.voice),
    }
}

/// **Whether a word of a call is still true**, so that it may go out again.
/// `now_in`: the call this node is in; `joining`: a join is under way.
///
/// "I answered" and "I am in another call" say where this node is. Sent again
/// after it left, such a word put the other into a dead call: both hung up,
/// one pressed call again at once, a copy of the other's old answer came in,
/// and the caller waited alone in the call that was over, ringing nobody
/// (Agent, 2026-12-25: 1 of 6). Every other word is about a call that is over
/// and stays true.
fn still_true(msg: &Wire, own_key: Option<&str>, now_in: Option<&[u8; 32]>, joining: bool) -> bool {
    let is_in = |call: &[u8; 32]| joining || now_in == Some(call);
    match msg {
        // Told by the caller about a third device, it only ends that device's ring.
        Wire::End { call_id, why, joined_key, .. } if why == "answered" && joined_key.as_deref() == own_key => is_in(call_id),
        Wire::Decline { live_call: Some(live), .. } => is_in(live),
        Wire::Shows { call_id, .. } => now_in == Some(call_id),
        _ => true,
    }
}

/// What this node knows of a call it was rung for and is not rung for again.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Past {
    /// Declined here, with the reason: the caller is told again.
    Declined(String),
    /// Its ring ended (stopped, or answered elsewhere).
    Ended,
}

/// One voice's rings in the window: when each call was first rung, and its id.
type RingLog = VecDeque<(Instant, [u8; 32])>;

/// This node's ringing state (one per [`Calls`]).
pub(crate) struct RingState {
    incoming: StdMutex<HashMap<String, Incoming>>,
    /// A ring for a younger call of the room than the one that rings here: it
    /// rings when that one is over with nobody in it.
    behind: StdMutex<HashMap<String, Incoming>>,
    /// The last call of the room that rang here until somebody else answered it: it
    /// is on, and whoever presses call goes there ([`Self::on_without_us`]).
    answered: StdMutex<HashMap<String, Incoming>>,
    outgoing: StdMutex<HashMap<String, Outgoing>>,
    rate: StdMutex<HashMap<String, RingLog>>,
    /// The last calls that rang here and are over ([`Past`]), newest last.
    past: StdMutex<VecDeque<([u8; 32], Instant, Past)>>,
    /// Who rang here lately, for "calls again".
    pub(crate) rang: StdMutex<crate::notifications::Rang>,
    bus: tokio::sync::broadcast::Sender<serde_json::Value>,
}

impl Default for RingState {
    fn default() -> Self {
        Self {
            incoming: StdMutex::new(HashMap::new()),
            behind: StdMutex::new(HashMap::new()),
            answered: StdMutex::new(HashMap::new()),
            outgoing: StdMutex::new(HashMap::new()),
            rate: StdMutex::new(HashMap::new()),
            past: StdMutex::new(VecDeque::new()),
            rang: StdMutex::default(),
            bus: tokio::sync::broadcast::channel(64).0,
        }
    }
}

fn lock<T>(m: &StdMutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn ringing_json(room: &str, i: &Incoming) -> serde_json::Value {
    json!({
        "type": "call_ringing",
        "room": room,
        "call_id": hex::encode(i.call_id),
        "by": { "member": i.caller.voice, "node": i.node, "person": i.caller.voice },
        "video": i.video,
        "since_ms": i.since_ms,
    })
}

fn ended_json(room: &str, call_id: &[u8; 32], why: &str) -> serde_json::Value {
    json!({ "type": "call_ring_ended", "room": room, "call_id": hex::encode(call_id), "why": why })
}

impl RingState {
    /// Subscribe to this node's ring events.
    pub(crate) fn subscribe(&self) -> tokio::sync::broadcast::Receiver<serde_json::Value> {
        self.bus.subscribe()
    }

    fn publish(&self, v: serde_json::Value) {
        let _ = self.bus.send(v);
    }

    /// Counts CALLS, not envelopes: a ring is sent again while it lasts
    /// ([`RING_RETRY_EVERY`]) and a rejoin asks who is in a call
    /// (`Calls::ask_who_is_in`), so counting envelopes used up the allowance
    /// after two calls in a row, and every ask and both-pressed ring after
    /// that was dropped (Client 12-18: calling again took 4 s from the third
    /// call on, and once left two people in two calls). A ring for a call id
    /// already counted in the window passes.
    fn rate_ok(&self, sender: &str, call_id: &[u8; 32], now: Instant) -> bool {
        let mut r = lock(&self.rate);
        let q = r.entry(sender.to_owned()).or_default();
        while q
            .front()
            .is_some_and(|(t, _)| now.duration_since(*t) >= RATE_WINDOW)
        {
            q.pop_front();
        }
        if q.iter().any(|(_, c)| c == call_id) {
            return true;
        }
        if q.len() >= RATE_MAX {
            return false;
        }
        q.push_back((now, *call_id));
        true
    }

    /// Keep what became of a call's ring here (the last 32).
    fn note_past(&self, call_id: [u8; 32], past: Past) {
        let mut q = lock(&self.past);
        q.retain(|(c, _, _)| *c != call_id);
        q.push_back((call_id, Instant::now(), past));
        while q.len() > 32 {
            q.pop_front();
        }
    }

    /// What a ring for `call_id` finds here: a call declined on this device
    /// stays declined, and one whose ring just ended does not ring again from
    /// a copy that was still under way ([`LATE_COPY`]).
    fn past_of(&self, call_id: &[u8; 32], now: Instant) -> Option<Past> {
        lock(&self.past)
            .iter()
            .find(|(c, at, p)| c == call_id && (matches!(p, Past::Declined(_)) || now.duration_since(*at) < LATE_COPY))
            .map(|(_, _, p)| p.clone())
    }

    /// End this node's incoming ring in `room` (if it is `call_id`, or any
    /// when `None`) and say why. Returns the ring it ended.
    pub(crate) fn end_incoming(&self, room: &str, call_id: Option<&[u8; 32]>, why: &str) -> Option<Incoming> {
        let mut map = lock(&self.incoming);
        let hit = map
            .get(room)
            .is_some_and(|i| call_id.is_none_or(|c| *c == i.call_id));
        let gone = if hit { map.remove(room) } else { None };
        drop(map);
        // A ring that ran out may have left the map before this is said.
        if let Some(c) = call_id.or(gone.as_ref().map(|i| &i.call_id)) {
            lock(&self.rang).over(c, crate::notifications::RangOut::of(why));
        }
        if let Some(i) = &gone {
            if why == "answered_elsewhere" {
                lock(&self.answered).insert(room.to_owned(), i.clone());
            }
            self.publish(ended_json(room, &i.call_id, why));
        }
        gone
    }

    /// The call of `room` that rang here until somebody else answered it, for as long
    /// as its row would be looked at, too. Whether anybody is still in it is asked by
    /// whoever goes there.
    pub(crate) fn on_without_us(&self, room: &str) -> Option<Incoming> {
        let window = Duration::from_millis(crate::call_routes::JOIN_EXISTING_WINDOW_MS);
        lock(&self.answered).get(room).filter(|i| i.heard.elapsed() <= window).cloned()
    }

    /// Whether `call_id` rings in `room` now, here or from here.
    fn rings(&self, room: &str, call_id: &[u8; 32]) -> bool {
        lock(&self.incoming).get(room).is_some_and(|i| i.call_id == *call_id)
            || lock(&self.outgoing).get(room).is_some_and(|o| o.call_id == *call_id && !o.over)
    }

    /// The rings live on this node now, for a client that (re)connects.
    /// How many incoming rings are live (the stale ones dropped first).
    pub(crate) fn live_count(&self) -> usize {
        let now = Instant::now();
        let mut map = lock(&self.incoming);
        map.retain(|_, i| now.duration_since(i.heard) < RING_STALE_AFTER);
        map.len()
    }

    pub(crate) fn live(&self) -> serde_json::Value {
        let now = Instant::now();
        let mut map = lock(&self.incoming);
        map.retain(|_, i| now.duration_since(i.heard) < RING_STALE_AFTER);
        let out: Vec<serde_json::Value> = map.iter().map(|(r, i)| ringing_json(r, i)).collect();
        json!({ "ringing": out })
    }

    /// The incoming ring in `room`, if any.
    pub(crate) fn incoming_in(&self, room: &str) -> Option<Incoming> {
        lock(&self.incoming).get(room).cloned()
    }

    fn members_view(&self, room: &str) -> serde_json::Value {
        let rows: Vec<serde_json::Value> = lock(&self.outgoing)
            .get(room)
            .map(|o| {
                by_person(o.targets.values())
                    .into_iter()
                    .map(|(v, s)| json!({ "member": v, "person": v, "state": s }))
                    .collect()
            })
            .unwrap_or_default();
        serde_json::Value::Array(rows)
    }
}

// ─── the wire: send and receive ──────────────────────────────────────────────

impl Calls {
    /// `i` rings on this device: said once, however often the ring comes.
    fn ring_here(&self, room: &str, i: Incoming) {
        let fresh = {
            let mut map = lock(&self.ring.incoming);
            let same = map.get(room).is_some_and(|o| o.call_id == i.call_id && o.caller == i.caller && o.node == i.node);
            map.insert(room.to_owned(), i.clone());
            !same
        };
        if !fresh {
            return;
        }
        tracing::info!(room = %room, "call: ringing");
        lock(&self.ring.rang).rings(room, &i.caller.voice, i.call_id, now_ms() as i64);
        self.ring.publish(ringing_json(room, &i));
        self.open_ahead(room, i.call_id, i.node.iter().cloned().collect());
        let (me, room) = (self.self_arc(), room.to_owned());
        tokio::spawn(async move {
            tokio::time::sleep(RING_STALE_AFTER).await;
            if let Some(c) = me {
                let _ = c.ring.end_incoming(&room, Some(&i.call_id), "timeout");
            }
        });
    }

    /// The connection for sound to `nodes` is opened while `call_id` rings, so
    /// nobody waits for it when they answer: about 1.5 s of every call after a
    /// pause (CIRISServer#1145, CIRISEdge#1263). In a chat of two only. Nobody
    /// is told of it, and Edge reports no link of a call that is not answered:
    /// that somebody could be reached is nothing the caller should learn. Edge
    /// leaves out whom this person refuses.
    fn open_ahead(&self, room: &str, call_id: [u8; 32], nodes: Vec<String>) {
        let Some(me) = self.self_arc().filter(|_| !nodes.is_empty()) else { return };
        let room = room.to_owned();
        tokio::spawn(async move {
            if !matches!(me.rooms.view(&room).await, Ok(Some(v)) if v.roster.len() <= 2) {
                return;
            }
            let Some(m) = me.mesh() else { return };
            let call = ciris_edge::call::types::CallId(call_id);
            let peers: Vec<_> = nodes.iter().map(|n| ciris_edge::store_port::PeerRef::new(n)).collect();
            if let Some(h) = m.handle().await.as_ref() {
                h.expect_call(&Arc::from(room.as_str()), call, &peers).await;
            }
            while me.ring.rings(&room, &call_id) {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            if let Some(h) = m.handle().await.as_ref() {
                h.forget_expected(&call);
            }
        });
    }

    /// The address of the device with the room key `key`: that key. Except for
    /// this person's own FIRST device, whose room key is the person's voice as
    /// well: this node answers for the voice too, so the mailbox handed such a
    /// letter to this very device, and the first one never heard it (measured
    /// 2026-12-26: a person's second device asked who is in the call, got no
    /// answer, and opened a second one). It is written to at its node.
    fn address_for(&self, room: &str, key: &str, from: &From) -> String {
        if key == from.voice && from.key.as_deref().is_some_and(|k| k != key) {
            if let Some(n) = self.book().and_then(|b| b.node_of_key(room, &from.voice, key)).filter(|n| n != self.node()) {
                return n;
            }
        }
        key.to_owned()
    }

    /// Seal `msg` to the room key `key` of one device (its `kem`) and hand it
    /// to the mailbox as a `RoomBody`. Returns the envelope id.
    pub(crate) async fn send_ring(&self, key: &str, kem: &[u8], msg: &Wire, from: &From) -> Result<[u8; 16], String> {
        let rcpt = ciris_verify_core::edition2::identity_ref_thumbprint(&self.address_for(msg.room(), key, from))
            .ok_or_else(|| "the room key is not an identity reference".to_owned())?;
        let rk = RecipientKey::from_bytes(kem).map_err(|e| format!("room key: {e}"))?;
        let sealed = Rooms::seal_to(&rk, ROOM_WRAP_INFO.as_bytes(), &msg.encode(from)).map_err(|e| e.to_string())?;
        let mut id = [0u8; 16];
        ciris_crypto::random::fill(&mut id).map_err(|e| format!("rng: {e}"))?;
        let m = self.mesh().ok_or_else(|| "no mesh runs on this node".to_owned())?;
        let g = m.handle().await;
        let h = g.as_ref().ok_or_else(|| "the mesh stopped".to_owned())?;
        h.send_sealed(id, rcpt, RING_TTL_S, SealedScope::RoomBody, Arc::from(sealed))
            .map_err(|e| e.to_string())?;
        Ok(id)
    }

    /// Send a word of a call that has to arrive (an answer, a decline, an
    /// end) and say what became of it within `wait` (`pending` when nothing
    /// did yet). The mesh sends a room message once and holds none: in a new
    /// room, before the rows that name a device's node have arrived, it is
    /// `no_route` at once, and the caller rang on until the ring ran out. It
    /// is sent again until it is delivered ([`Self::repeat_word`]).
    pub(crate) async fn send_word(&self, key: &str, kem: &[u8], msg: Wire, from: &From, wait: Duration) -> Result<String, String> {
        let id = self.send_ring(key, kem, &msg, from).await?;
        let until = Instant::now() + wait;
        let out = loop {
            if let Some(o) = self.rooms.envelope_outcome(&id) {
                break o;
            }
            if Instant::now() >= until {
                break "pending".to_owned();
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        let copies = if taken_by_another(key, &self.rooms.seated_devices(msg.room()).await) { WORD_COPIES } else { 0 };
        let again = match word_again(Some(&out)) {
            Again::Wait | Again::Send | Again::Later => true,
            Again::Arrived => copies > 0,
            Again::Never => false,
        };
        if again {
            if let Some(me) = self.self_arc() {
                let (key, kem, from) = (key.to_owned(), kem.to_vec(), from.clone());
                tokio::spawn(async move { me.repeat_word(&key, &kem, &msg, &from, id, copies).await });
            }
        }
        Ok(out)
    }

    fn word_still_true(&self, msg: &Wire, from: &From) -> bool {
        let now_in = self.current(msg.room()).map(|j| j.call_id());
        still_true(msg, from.key.as_deref(), now_in.as_ref(), self.join_under_way())
    }

    /// Until it is delivered; with `copies`, that many times more after that
    /// ([`taken_by_another`]). A word heard twice changes nothing.
    async fn repeat_word(&self, key: &str, kem: &[u8], msg: &Wire, from: &From, mut id: [u8; 16], mut copies: u8) {
        let until = Instant::now() + WORD_RETRY_FOR;
        let mut again = 0u32;
        while Instant::now() < until {
            tokio::select! {
                () = tokio::time::sleep(WORD_RETRY_EVERY) => {}
                () = crate::node_control::stopping() => return,
            }
            if !self.word_still_true(msg, from) {
                return;
            }
            match word_again(self.rooms.envelope_outcome(&id).as_deref()) {
                Again::Arrived if copies > 0 => {
                    copies -= 1;
                    match self.send_ring(key, kem, msg, from).await {
                        Ok(next) => id = next,
                        Err(_) => return,
                    }
                }
                Again::Arrived => {
                    if again > 0 {
                        tracing::info!(room = %msg.room(), again, "call: an answer, decline or end arrived after it was sent again");
                    }
                    return;
                }
                Again::Never => return,
                Again::Wait => {}
                a @ (Again::Send | Again::Later) => {
                    if a == Again::Later {
                        tokio::select! {
                            () = tokio::time::sleep(WORD_RATE_WAIT.saturating_sub(WORD_RETRY_EVERY)) => {}
                            () = crate::node_control::stopping() => return,
                        }
                        if !self.word_still_true(msg, from) {
                            return;
                        }
                    }
                    match self.send_ring(key, kem, msg, from).await {
                        Ok(next) => {
                            id = next;
                            again += 1;
                        }
                        Err(e) => {
                            tracing::info!(room = %msg.room(), error = %e, "call: an answer, decline or end could not be sent again");
                            return;
                        }
                    }
                }
            }
        }
        tracing::info!(room = %msg.room(), again, "call: an answer, decline or end never reached the other device");
    }

    /// This device is in no call of `room` yet, and is opening or joining one,
    /// or going from one to another.
    fn on_the_way_in(&self, room: &str) -> bool {
        self.current(room).is_none() && (self.joining_in.in_flight(room) || self.give_ways.in_flight(room))
    }

    /// A ring that came while this device was joining a call in `room`: again,
    /// when it is in it, or could not join.
    fn after_joining(self: Arc<Self>, room: String, rcpt: [u8; 32], bytes: Vec<u8>) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
        Box::pin(async move {
            let until = Instant::now() + RING_STALE_AFTER;
            while self.on_the_way_in(&room) {
                if Instant::now() >= until {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            self.on_envelope(rcpt, &bytes).await;
        })
    }

    /// One delivered envelope: open it as a ring under a voice held here, or
    /// leave it (an invitation is the rooms code's).
    pub(crate) async fn on_envelope(&self, rcpt: [u8; 32], bytes: &[u8]) {
        let to_this_node = ciris_verify_core::edition2::identity_ref_thumbprint(self.node()) == Some(rcpt);
        let (group, my_voice, my_kid, pt) = match self.rooms.voice_secret(&rcpt).await {
            Some((group, sk, my_voice)) => match Rooms::open_sealed(&sk, ROOM_WRAP_INFO.as_bytes(), bytes) {
                Ok(pt) => (group, my_voice, rcpt, pt.to_vec()),
                Err(_) => return,
            },
            None if to_this_node => match self.rooms.opened_for_this_node(ROOM_WRAP_INFO.as_bytes(), bytes).await {
                Some(opened) => opened,
                None => return,
            },
            None => return,
        };
        let Some((msg, from)) = Wire::decode(&pt) else {
            // Much else comes to the node's address (invitations, answers).
            if !to_this_node {
                tracing::info!("call: a ring envelope did not decode");
            }
            return;
        };
        if msg.room() != group {
            tracing::info!("call: a ring for another room than the voice it was sealed to");
            return;
        }
        // The sender's voice must be on the room's roster as held here.
        let on_roster = match self.rooms.view(&group).await {
            Ok(Some(v)) => v.roster.contains(&from.voice),
            _ => false,
        };
        if !on_roster {
            tracing::info!(room = %group, "call: a ring from a voice not on the room's roster; dropped");
            return;
        }
        // The sender's node: only the room's own rows about its room key name
        // one. The ring itself names none and proves nothing.
        let node = self.node_of(&group, &from).await;
        // Which of this person's devices this is.
        let my_key = ciris_verify_core::edition2::identity_ref(&my_kid);
        match msg {
            Wire::Shows { room, call_id, at_ms, shows, people } => {
                // Only from a device the room's own rows name, about this call.
                let (Some(j), Some(node)) = (self.current(&room).filter(|j| j.call_id() == call_id), node.clone()) else {
                    if let Some(n) = node.filter(|_| from.voice != my_voice) {
                        if self.somebody_had_answered(&room, call_id, &n) {
                            return;
                        }
                    }
                    tracing::info!(room = %room, "call: a word on what a device can show, from none this one knows in its call");
                    return;
                };
                j.said_it_is_in(&node);
                j.limits_changed(|l| {
                    l.heard_people(&node, at_ms, people);
                    if let Some(shows) = shows {
                        l.heard(&node, at_ms, shows);
                    }
                });
                self.look_for_older(&j, |o| o.spoke(&node));
                // Whoever says it wants to know it too.
                self.say_what_this_shows(&j);
            }
            Wire::Ring {
                room,
                call_id,
                video,
                since_ms,
                alert,
            } => {
                // This device is opening or joining a call in this room at this
                // moment. The ring is looked at when that is through, as one
                // that comes to a device in a call. Taken as an ordinary ring
                // it stayed noted beside the call: the next press answered it,
                // and stood before a call everybody had left for 20 s
                // (measured 2026-12-25, #1129).
                if self.on_the_way_in(&room) {
                    if let Some(me) = self.self_arc() {
                        tokio::spawn(me.after_joining(room, rcpt, bytes.to_vec()));
                        return;
                    }
                }
                // An ask about the call this node is in rings nobody here:
                // it is answered, never limited.
                let in_it = self.current(&room).is_some_and(|j| j.call_id() == call_id);
                // A `notify` ask rings nobody: past the limit only its notice
                // is dropped, and it is still answered (`not_in`), so a caller
                // above the limit does not wait out its probe (Client 12-18).
                let notify = Alert::parse(&alert) == Some(Alert::Notify);
                let over = !in_it && !self.ring.rate_ok(&from.voice, &call_id, Instant::now());
                if over && !notify {
                    tracing::info!(room = %room, "call: rung too often by one voice; dropped");
                    return;
                }
                // Another device of this person asks whether this one is in
                // the call (`Calls::ask_who_is_in`). It rings nobody here: this
                // one says which call it is in, or that it is in none.
                if from.voice == my_voice && self.current(&room).is_none_or(|j| j.call_id() != call_id) {
                    match self.current(&room) {
                        Some(j) if j.here() != Here::Waiting => self.tell_live_call(&room, &j, call_id, &from).await,
                        Some(_) => {}
                        None if notify => self.say_not_in(&room, call_id, &from, &my_voice, &my_key).await,
                        None => {}
                    }
                    return;
                }
                if let Some(j) = self.current(&room) {
                    // Already in a call of this room: nothing to ring. Of two
                    // calls the older stays, on every device alike
                    // ([`crate::which_call`]; #955, CIRISServer#1129). One this
                    // device was not let into yet may have nobody in it.
                    let here = j.here();
                    let does = if notify && j.not_let_in() && call_id < j.call_id() {
                        // Nobody has let this device in yet, and somebody asks
                        // about an older call: it may be the one they are in.
                        Does::GoesUnlessLetIn
                    } else if notify {
                        Does::Stays
                    } else {
                        which(&j.call_id(), &call_id, here, Heard::Ring, now_ms())
                    };
                    if does == Does::GoesUnlessLetIn {
                        self.go_unless_let_in(&room, &j, call_id, from, node, video, since_ms);
                        return;
                    }
                    if does == Does::Stays {
                        // This node's call stays. In a room of two the other
                        // call, when its id is the higher, is the one that
                        // gives way (`which_call`): it is over, and
                        // pressing call later must not walk into it (its row
                        // is recent, and its withdrawal may not have landed).
                        let pair = matches!(self.rooms.view(&room).await, Ok(Some(v)) if v.roster.len() <= 2);
                        if pair && j.opened() && j.call_id() < call_id {
                            crate::call_routes::mark_call_over(call_id);
                        }
                        // Tell the caller which call is live here: a caller
                        // that opened a call nobody answered joins this one
                        // (field 2026-12-14: the caller had left this call and
                        // pressed call again; the ring was dropped, and the two
                        // people sat in two calls of one room).
                        if call_id == j.call_id() {
                            // A member that rejoined this call through its
                            // row asks who is in it (`Calls::join`): this node
                            // is. A ring for the call a node is in is
                            // otherwise nothing to it.
                            // One that still waits to be let in does not
                            // answer an ask: two of them would keep each other
                            // waiting before an empty call. One that is in it
                            // and has heard of nobody yet does: friends who
                            // come back to their last call in the same moment
                            // find each other by it, and with all of them
                            // silent each opened a new call (2026-12-25).
                            let here_too = Wire::End {
                                room: room.clone(),
                                call_id,
                                why: "answered".into(),
                                joined_by: Some(j.me().voice.clone()),
                                joined_key: j.me().key.clone(),
                            };
                            if !(notify && j.not_let_in()) {
                                if let Err(e) = self.send_word(from.address(), &from.kem, here_too, j.me(), Duration::ZERO).await {
                                    tracing::info!(room = %room, error = %e, "call: could not tell a member this node is in the call");
                                }
                            }
                            if let Some(n) = &node {
                                self.member_joined(&room, n).await;
                            }
                        } else if here != Here::Waiting {
                            self.tell_live_call(&room, &j, call_id, &from).await;
                        }
                        return;
                    }
                    let why = if j.opened() { "both_called" } else { "rung" };
                    tracing::info!(
                        room = %room,
                        why,
                        "call: this node's call gives way and it answers the other's"
                    );
                    self.give_way(&room, &j, call_id, from, node, video, since_ms, why).await;
                    return;
                }
                if Alert::parse(&alert) == Some(Alert::Notify) {
                    if !over {
                        self.ring.publish(json!({
                            "type": "call_notice",
                            "room": room,
                            "call_id": hex::encode(call_id),
                            "by": { "member": from.voice, "node": node, "person": from.voice },
                            "video": video,
                            "since_ms": since_ms,
                        }));
                    }
                    // A member that came into a call without hearing a ring asks
                    // who is in it (`Calls::join`). This node is in no call: say
                    // so, and the asker opens a new call at once instead of
                    // waiting out its probe (Client 12-18: a leave answered just
                    // before the next press left the presser 4 s in the old call,
                    // every call from the third). Whoever is still on the way in
                    // says nothing (above).
                    self.say_not_in(&room, call_id, &from, &my_voice, &my_key).await;
                    return;
                }
                match self.ring.past_of(&call_id, Instant::now()) {
                    // The caller rings on after a no: it never heard it. It is
                    // told again, and nothing rings here.
                    Some(Past::Declined(reason)) => {
                        let me = From {
                            voice: my_voice.clone(),
                            key: Some(my_key.clone()),
                            kem: self.rooms.voice_kem_of(&my_key).await.unwrap_or_default(),
                        };
                        let no = Wire::Decline { room: room.clone(), call_id, reason, live_call: None };
                        match self.send_word(from.address(), &from.kem, no, &me, Duration::ZERO).await {
                            Ok(_) => tracing::info!(room = %room, "call: rung again for a call declined here; the caller is told again"),
                            Err(e) => tracing::info!(room = %room, error = %e, "call: could not tell the caller again that this was declined"),
                        }
                        return;
                    }
                    Some(Past::Ended) => return,
                    None => {}
                }
                let i = Incoming {
                    call_id,
                    caller: from,
                    node,
                    video,
                    since_ms,
                    heard: Instant::now(),
                };
                // Two calls of the room ring here: the older one stays
                // ([`crate::which_call`]), and answering it leads to it. Its
                // caller comes there as well.
                {
                    let map = lock(&self.ring.incoming);
                    if map.get(&room).is_some_and(|o| o.call_id < i.call_id && o.heard.elapsed() < RING_STALE_AFTER) {
                        lock(&self.ring.behind).insert(room.clone(), i);
                        tracing::info!(room = %room, "call: rung for a younger call while the older one rings here");
                        return;
                    }
                }
                self.ring_here(&room, i);
            }
            Wire::End {
                room,
                call_id,
                why,
                joined_by,
                joined_key,
            } => {
                // Only the device that says it is not in the call. In a chat of
                // two the other person said so while this person's own other
                // device was in it, and this one opened a second call beside it
                // (Client, 2026-12-25). Whoever asked counts the answers
                // (`Calls::join_now`).
                if why == NOT_IN {
                    let asked = self.current(&room).filter(|j| j.call_id() == call_id);
                    tracing::info!(room = %room, device = %from.address(), counts = asked.is_some(), "call: a device says that it is not in the call");
                    if let Some(j) = asked {
                        j.said_not_in(from.address());
                    }
                    return;
                }
                // A callee's answer to this node's ring: its voice and room
                // key are `answered_by`; its node is on the call's roster only
                // by the room's own rows (above).
                {
                    let mut o = lock(&self.ring.outgoing);
                    if let Some(out) = o.get_mut(&room) {
                        if out.call_id == call_id && why == "answered" {
                            out.answered_by = Some((
                                joined_by.clone().unwrap_or_else(|| from.voice.clone()),
                                joined_key.clone().or_else(|| from.key.clone()),
                            ));
                        }
                    }
                }
                // "I am in it" is what a device says of itself. Whoever called also tells
                // every device it rang which one answered, and goes on telling one that
                // is off long after leaving: a copy of that, read as "I am in it", put
                // them back into a call they had left, and whoever called again sat
                // there alone (Agent, 2026-12-29).
                let of_itself = speaks_of_itself(&from, joined_by.as_deref(), joined_key.as_deref());
                let gone = node.as_deref().is_some_and(|n| self.current(&room).is_some_and(|j| j.has_left(n)));
                // Their answer to the call this device has just hung up as empty. A call
                // with somebody in it that it is in by now stays.
                let free = self.current(&room).is_none_or(|j| j.call_id() != call_id && !j.was_answered() && j.others_present().is_empty());
                if why == "answered" && of_itself && free && from.voice != my_voice {
                    if let Some(n) = node.as_deref().filter(|n| self.somebody_had_answered(&room, call_id, n)) {
                        // The next press is under way, or through: it may have opened a
                        // second call. With nobody in that, it gives way at once.
                        if self.on_the_way_in(&room) {
                            if let Some(me) = self.self_arc() {
                                tokio::spawn(me.after_joining(room, rcpt, bytes.to_vec()));
                            }
                            return;
                        }
                        if let Some(j) = self.current(&room).filter(|j| j.call_id() != call_id) {
                            tracing::info!(room = %room, "call: they are in the call this device had hung up; its new one gives way");
                            let (video, since_ms, node) = (j.video(), chrono::Utc::now().timestamp_millis(), Some(n.to_owned()));
                            self.give_way(&room, &j, call_id, from, node, video, since_ms, "live_call").await;
                            return;
                        }
                    }
                }
                if why == "answered" && (of_itself || !gone) {
                    match self.current(&room) {
                        Some(j) if j.call_id() == call_id && !of_itself => {}
                        Some(j) if j.call_id() == call_id => {
                            tracing::info!(room = %room, device = %from.address(), "call: a device says that it is in the call");
                            j.answered_from(from.address());
                            j.heard_inside();
                        }
                        // They came to a call this node has given up: they hear
                        // where it went, or they wait there for nobody.
                        Some(j) if from.voice != my_voice && j.here() != Here::Waiting && crate::call_routes::call_is_over(&call_id) => {
                            self.tell_live_call(&room, &j, call_id, &from).await;
                        }
                        _ => {}
                    }
                    if let Some(n) = &node {
                        self.member_joined(&room, n).await;
                    }
                }
                let why = match (why.as_str(), joined_by.as_deref()) {
                    ("answered", Some(j)) if j != my_voice => "answered_elsewhere",
                    // This person answered on another of their devices.
                    ("answered", _) if joined_key.as_deref().is_some_and(|k| k != my_key) => "answered_elsewhere",
                    (w, _) if END_WHYS.contains(&w) => END_WHYS
                        .iter()
                        .find(|x| **x == w)
                        .copied()
                        .unwrap_or("cancelled"),
                    _ => "cancelled",
                };
                // The caller stopped ringing with nobody in the call: that
                // call is over. (Answered, here or elsewhere, is a live call. And one
                // this device is in, or on its way into: its answer crossed the word.)
                let in_it = self.joining_in.in_flight(&room) || self.current(&room).is_some_and(|j| j.call_id() == call_id);
                if !matches!(why, "answered" | "answered_elsewhere") && !in_it {
                    crate::call_routes::mark_call_over(call_id);
                }
                self.ring.note_past(call_id, Past::Ended);
                let ended = self.ring.end_incoming(&room, Some(&call_id), why).is_some();
                // The ring that waited behind it: over itself, or its turn now.
                let next = {
                    let mut behind = lock(&self.ring.behind);
                    let mine = behind.get(&room).is_some_and(|b| b.call_id == call_id);
                    if mine || ended { behind.remove(&room).filter(|_| !mine) } else { None }
                };
                if let Some(i) = next.filter(|i| {
                    !matches!(why, "answered" | "answered_elsewhere")
                        && i.heard.elapsed() < RING_STALE_AFTER
                        && !crate::call_routes::call_is_over(&i.call_id)
                }) {
                    self.ring_here(&room, i);
                }
            }
            Wire::Decline {
                room,
                call_id,
                reason,
                live_call,
            } => {
                let reason = if DECLINE_REASONS.contains(&reason.as_str()) {
                    reason
                } else {
                    "declined".to_owned()
                };
                let state: &'static str = if reason == "busy" { "busy" } else { "declined" };
                // In another call: not in the one they were asked about.
                if live_call.is_some_and(|l| l != call_id) {
                    if let Some(j) = self.current(&room).filter(|j| j.call_id() == call_id) {
                        j.said_not_in(from.address());
                    }
                }
                // What a person says on one device counts for all of theirs:
                // the others stop ringing.
                let (hit, quiet) = {
                    let mut map = lock(&self.ring.outgoing);
                    match map.get_mut(&room) {
                        Some(o) if o.call_id == call_id && o.targets.values().any(|t| t.voice == from.voice) => {
                            let mut quiet = Vec::new();
                            for (k, t) in o.targets.iter_mut().filter(|(_, t)| t.voice == from.voice) {
                                if t.state == "ringing" && k != from.address() {
                                    quiet.push(k.clone());
                                }
                                t.state = state;
                            }
                            if live_call.is_some() {
                                o.elsewhere.insert(from.voice.clone());
                            }
                            (true, quiet)
                        }
                        _ => (false, Vec::new()),
                    }
                };
                if let Some(j) = self.current(&room).filter(|_| !quiet.is_empty()) {
                    let end = Wire::End {
                        room: room.clone(),
                        call_id,
                        why: "declined".into(),
                        joined_by: None,
                        joined_key: None,
                    };
                    for k in quiet {
                        let Some(kem) = self.rooms.voice_kem_of(&k).await else { continue };
                        let _ = self.send_word(&k, &kem, end.clone(), j.me(), Duration::ZERO).await;
                    }
                }
                // The member is in another call of the room: this node goes
                // there, or stays and says where it is, by the same rule as for
                // a ring (CIRISServer#1129). What was heard of an own call that
                // is over by now counts for the one this node is in.
                let switch = live_call.and_then(|live| {
                    let j = self.current(&room).filter(|j| j.call_id() != live)?;
                    Some((which(&j.call_id(), &live, j.here(), Heard::Busy, now_ms()), j, live))
                });
                match &switch {
                    Some((Does::GoesUnlessLetIn, j, live)) => {
                        let since_ms = chrono::Utc::now().timestamp_millis();
                        self.go_unless_let_in(&room, j, *live, from, node, j.video(), since_ms);
                        return;
                    }
                    // Their word was about an older call of this node's, or they
                    // don't know of this one: told once, and by the rule they
                    // come. A device before 0.7.10 reads it as the answer to
                    // its own ring, or not at all.
                    Some((Does::Stays, j, live)) if j.here() != Here::Waiting => self.tell_live_call(&room, j, *live, &from).await,
                    _ => {}
                }
                if let Some((Does::Goes, j, live)) = switch {
                    tracing::info!(room = %room, "call: a member is in the room's live call; this node's call gives way and it joins that one");
                    let (video, since_ms) = (j.video(), chrono::Utc::now().timestamp_millis());
                    self.give_way(&room, &j, live, from, node, video, since_ms, "live_call").await;
                    return;
                }
                if hit {
                    self.notify_caller(
                        &room,
                        json!({ "type": "declined", "member": from.voice, "node": node,
                                "person": from.voice, "reason": reason }),
                    );
                }
            }
        }
    }

    /// Start ringing the room for this node's new call: every device of every
    /// other member. `extra` adds voices the caller names (with their keys)
    /// beyond the roster.
    pub(crate) fn start_ring(
        self: &Arc<Self>,
        room: String,
        call_id: [u8; 32],
        video: bool,
        alert: Alert,
        from: From,
        extra: Vec<(String, Vec<u8>)>,
    ) {
        if alert == Alert::Open {
            return;
        }
        let me = Arc::clone(self);
        tokio::spawn(async move {
            // At once: this device opened the call a moment ago, so nobody can
            // have answered it yet. (Until 0.7.10 a ring waited 2.5 s for one
            // that had: 0.5's rule for a call that was joined.) A member in
            // another call of the room hears it too, and says which.
            if me.current(&room).is_none_or(|j| j.call_id() != call_id) {
                return;
            }
            me.ask_own_devices(&room, call_id, video, &from).await;
            let mut to = me.ring_targets(&room, &from, false).await;
            for (v, kem) in extra {
                if !to.iter().any(|d| d.voice == v) {
                    to.push(SeatedDevice { key: v.clone(), voice: v, kem });
                }
            }
            if to.is_empty() {
                tracing::info!(room = %room, "call: nobody to ring (no other voice on the room's roster with a key held here)");
                me.notify_caller(&room, json!({ "type": "ringing", "members": [] }));
                return;
            }
            let since_ms = chrono::Utc::now().timestamp_millis();
            let ring = Wire::Ring {
                room: room.clone(),
                call_id,
                video,
                since_ms,
                alert: alert.token().to_owned(),
            };
            let mut targets = HashMap::new();
            for d in &to {
                let (state, id) = match me.send_ring(&d.key, &d.kem, &ring, &from).await {
                    Ok(id) => ("ringing", id),
                    Err(e) => {
                        tracing::info!(room = %room, error = %e, "call: a ring could not be sent");
                        ("unreachable", [0; 16])
                    }
                };
                targets.insert(d.key.clone(), Target { voice: d.voice.clone(), state, id });
            }
            lock(&me.ring.outgoing).insert(
                room.clone(),
                Outgoing {
                    call_id,
                    targets,
                    over: false,
                    answered_by: None,
                    elsewhere: HashSet::new(),
                },
            );
            // A phone that sleeps is woken; the ring is sent again while it lasts.
            match alert {
                Alert::Ring => me.rooms.wake_the_others(&room, crate::wake::Kind::Call),
                Alert::Notify => me.rooms.wake_the_others(&room, crate::wake::Kind::Message),
                Alert::Open => {}
            }
            if alert == Alert::Ring {
                let nodes = me.book().map(|b| to.iter().filter_map(|d| b.node_of_key(&room, &d.voice, &d.key)).collect());
                me.open_ahead(&room, call_id, nodes.unwrap_or_default());
            }
            // The envelope outcomes: `no_route` is unreachable.
            tokio::time::sleep(Duration::from_millis(1500)).await;
            me.read_outcomes(&room);
            let view = me.ring.members_view(&room);
            if alert == Alert::Notify {
                lock(&me.ring.outgoing).remove(&room);
                me.notify_caller(&room, json!({ "type": "notified", "members": view }));
                return;
            }
            // Somebody can have answered while the rings were being sent: then
            // `attendee_joined` is out already, and "ringing" after it left the
            // caller's page ringing through the whole call (Client 12-25).
            let answered = lock(&me.ring.outgoing).get(&room).is_some_and(|o| o.call_id == call_id && o.answered_by.is_some())
                || me.current(&room).is_some_and(|j| j.call_id() == call_id && j.was_answered());
            if !answered {
                me.notify_caller(&room, json!({ "type": "ringing", "members": view }));
            }
            me.watch_ring(room, call_id, from, to, ring).await;
        });
    }

    /// The devices to ring in `room`, each by its own room key: every device
    /// of every other member, as the room seats them now; with `own_too` this
    /// person's other devices as well.
    pub(crate) async fn ring_targets(&self, room: &str, mine: &From, own_too: bool) -> Vec<SeatedDevice> {
        let mut all = self.rooms.seated_devices(room).await;
        all.retain(|d| if d.voice == mine.voice { own_too && Some(&d.key) != mine.key.as_ref() } else { true });
        all
    }

    fn read_outcomes(&self, room: &str) {
        let mut map = lock(&self.ring.outgoing);
        if let Some(o) = map.get_mut(room) {
            for t in o.targets.values_mut().filter(|t| t.state == "ringing") {
                if let Some(out) = self.rooms.envelope_outcome(&t.id) {
                    // Refused for the rate is not delivered either: the ring
                    // is sent again at its own pace ([`RING_RETRY_EVERY`]).
                    if out == "no_route" || out == "expired" || out == crate::rooms::ENVELOPE_RATE_LIMITED {
                        t.state = "unreachable";
                    }
                }
            }
        }
    }

    /// Every second until the ring is over: answered, cancelled, all
    /// declined, or timed out.
    async fn watch_ring(
        self: &Arc<Self>,
        room: String,
        call_id: [u8; 32],
        from: From,
        to: Vec<SeatedDevice>,
        ring: Wire,
    ) {
        let started = Instant::now();
        // The stay in the call that rang. Whoever leaves and comes back ("Rejoin")
        // asks anew who is in it: an answer to this ring is an old word there.
        let stay = self.current(&room);
        let same_stay = |j: &Arc<crate::call_routes::Joined>| stay.as_ref().is_some_and(|s| Arc::ptr_eq(s, j));
        // When each target's latest ring envelope was sent, and the targets
        // whose ring was delivered at least once.
        let mut sent_at: HashMap<String, Instant> = to.iter().map(|d| (d.key.clone(), started)).collect();
        let mut reached: HashSet<String> = HashSet::new();
        // The targets whose "delivered" may be another device's: rung again
        // for as long as the ring lasts.
        let unsure: HashSet<String> = to.iter().filter(|d| taken_by_another(&d.key, &to)).map(|d| d.key.clone()).collect();
        // When each linked member's leg was first seen up during this ring.
        let mut leg_since: HashMap<String, Instant> = HashMap::new();
        let (why, joined) = loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let (over, answered, elsewhere) = lock(&self.ring.outgoing).get(&room).map_or(
                (true, None, HashSet::new()),
                |o| (o.call_id != call_id || o.over, o.answered_by.clone(), o.elsewhere.clone()),
            );
            if over {
                return;
            }
            let Some(j) = self.current(&room) else {
                break ("cancelled", None);
            };
            // This node left the rung call for the room's live one.
            if j.call_id() != call_id {
                break ("cancelled", None);
            }
            if let Some(a) = answered {
                if same_stay(&j) {
                    j.mark_answered();
                }
                break ("answered", Some(a));
            }
            // A member that joined without hearing the ring (it pressed call
            // and joined through the call row) sends no answer when it runs
            // an older build: a leg to its node, up for LEG_ANSWER_GRACE and
            // from a member that did not say it is in another call, is its
            // answer. A leg alone is not: edge links the members of the ROOM,
            // in any of its calls.
            let linked = j.others_linked();
            let now = Instant::now();
            leg_since.retain(|n, _| linked.contains(n));
            for n in &linked {
                leg_since.entry(n.clone()).or_insert(now);
            }
            let leg = linked.iter().find_map(|n| {
                let voice = self.voice_of(&room, n);
                let up = now.duration_since(leg_since.get(n).copied().unwrap_or(now));
                leg_answers(voice.as_deref(), &elsewhere, up).then_some(voice)
            });
            if let Some(voice) = leg {
                // `joined_by` is a room key: the voice the book holds for the
                // linked node (seated only through an opened binding).
                if same_stay(&j) {
                    j.mark_answered();
                }
                break ("answered", voice.map(|v| (v, None)));
            }
            self.read_outcomes(&room);
            // Delivered rings, and the targets to ring again: a ring that
            // found no route is not the member's answer (field 2026-12-14:
            // the ring ended "cancelled" 7 s in, the caller still in the call,
            // and the callee reached the same call over the relay 13 s later).
            let again: Vec<String> = {
                let map = lock(&self.ring.outgoing);
                let Some(o) = map.get(&room) else { return };
                for (k, t) in &o.targets {
                    if self.rooms.envelope_outcome(&t.id).as_deref() == Some("delivered") {
                        reached.insert(k.clone());
                    }
                }
                o.targets
                    .iter()
                    .filter(|(k, t)| {
                        let since = sent_at.get(*k).map_or(RING_RETRY_EVERY, |at| at.elapsed());
                        ring_again(t.state, unsure.contains(*k), since, started.elapsed())
                    })
                    .map(|(k, _)| k.clone())
                    .collect()
            };
            for k in again {
                let Some(d) = to.iter().find(|d| d.key == k) else { continue };
                sent_at.insert(k.clone(), Instant::now());
                match self.send_ring(&k, &d.kem, &ring, &from).await {
                    Ok(id) => {
                        if unsure.contains(&k) {
                            tracing::debug!(room = %room, "call: a ring another device of this person may have taken is sent again");
                        } else {
                            tracing::info!(room = %room, "call: a ring that was not delivered is sent again");
                        }
                        if let Some(o) = lock(&self.ring.outgoing).get_mut(&room) {
                            if let Some(t) = o.targets.get_mut(&k) {
                                (t.state, t.id) = ("ringing", id);
                            }
                        }
                    }
                    Err(e) => tracing::info!(room = %room, error = %e, "call: a ring could not be sent again"),
                }
            }
            let (still, any_declined, unreached) = lock(&self.ring.outgoing).get(&room).map_or((false, false, false), |o| {
                (
                    o.targets.values().any(|t| t.state == "ringing" || t.state == "unreachable"),
                    o.targets.values().any(|t| t.state == "declined" || t.state == "busy"),
                    somebody_unreached(&o.targets, &reached),
                )
            });
            if !still {
                // Every member declined or is busy.
                if any_declined {
                    self.notify_caller(&room, json!({ "type": "no_answer", "why": "declined" }));
                }
                break ("declined", None);
            }
            if started.elapsed() >= RING_TIMEOUT {
                let why = no_answer_why(unreached);
                tracing::info!(room = %room, why, "call: nobody answered the ring");
                self.notify_caller(&room, json!({ "type": "no_answer", "why": why }));
                self.notify_caller(&room, crate::call_routes::no_answer_ended_json());
                tokio::time::sleep(Duration::from_millis(600)).await;
                let _ = self.leave_room(&room, "left").await;
                break ("timeout", None);
            }
        };
        let rung: Vec<String> = {
            let mut map = lock(&self.ring.outgoing);
            let Some(o) = map.get_mut(&room) else {
                return;
            };
            o.over = true;
            let r = o
                .targets
                .iter()
                .filter(|(_, t)| t.state == "ringing")
                .map(|(k, _)| k.clone())
                .collect();
            map.remove(&room);
            r
        };
        let end = Wire::End {
            room: room.clone(),
            call_id,
            why: why.to_owned(),
            joined_by: joined.as_ref().map(|(v, _)| v.clone()),
            joined_key: joined.and_then(|(_, k)| k),
        };
        for d in to.iter().filter(|d| rung.contains(&d.key)) {
            let _ = self.send_word(&d.key, &d.kem, end.clone(), &from, Duration::ZERO).await;
        }
        tracing::info!(room = %room, why, "call: ringing over");
    }

    /// Tell every other device in the call that has not heard it yet what the app
    /// of this one can show, or that it has not said so: then this device counts
    /// as silent there, and still as one that is not an older one.
    pub(crate) fn say_what_this_shows(&self, j: &Arc<crate::call_routes::Joined>) {
        let Some(me) = self.self_arc() else { return };
        if j.shows_untold().is_none() {
            return;
        }
        let j = j.clone();
        tokio::spawn(async move {
            // The rows that name a newcomer's device can come after its leg.
            for wait in [0u64, 2, 4, 8, 16] {
                tokio::time::sleep(Duration::from_secs(wait)).await;
                let room = j.room().to_owned();
                if me.current(&room).is_none_or(|c| !Arc::ptr_eq(&c, &j)) {
                    return;
                }
                let Some(book) = me.book() else { return };
                for d in me.ring_targets(&room, j.me(), true).await {
                    let Some(node) = book.node_of_key(&room, &d.voice, &d.key) else { continue };
                    let Some((at_ms, shows)) = j.shows_for(&node) else { continue };
                    let word = Wire::Shows { room: room.clone(), call_id: j.call_id(), at_ms, shows, people: j.app_video_people() };
                    if let Err(e) = me.send_word(&d.key, &d.kem, word, j.me(), Duration::ZERO).await {
                        tracing::info!(room = %room, error = %e, "call: could not tell a device what this one can show");
                        j.shows_not_told(&node);
                    }
                }
                if j.shows_untold().is_none() {
                    return;
                }
            }
        });
    }

    /// Tell a device that asked about `call_id` that this one is in no call.
    async fn say_not_in(&self, room: &str, call_id: [u8; 32], to: &From, my_voice: &str, my_key: &str) {
        let not_in = Wire::End { room: room.to_owned(), call_id, why: NOT_IN.into(), joined_by: None, joined_key: None };
        // Signed off as the room key the ask was sealed to: that is the device
        // it speaks for. The asker only reads the word, it answers nothing back.
        let me = From {
            voice: my_voice.to_owned(),
            key: Some(my_key.to_owned()),
            kem: self.rooms.voice_kem_of(my_voice).await.unwrap_or_default(),
        };
        match self.send_ring(to.address(), &to.kem, &not_in, &me).await {
            Ok(_) => tracing::info!(room = %room, asker = %to.address(), "call: asked whether this device is in the call; it is not"),
            Err(e) => tracing::info!(room = %room, error = %e, "call: could not tell the asker this node is in no call"),
        }
    }

    /// The next join in `room` goes to the call `i` names, as an answer to
    /// whoever named it.
    pub(crate) fn goes_to(&self, room: &str, i: Instead) {
        let i = Incoming { call_id: i.to, caller: i.from, node: i.node, video: i.video, since_ms: i.since_ms, heard: Instant::now() };
        lock(&self.ring.incoming).insert(room.to_owned(), i);
    }

    /// This device answered the older of two rings and is in `j`: whoever rang
    /// for the younger one hears which call it is, and comes.
    pub(crate) async fn tell_who_rang_behind(&self, room: &str, j: &crate::call_routes::Joined) {
        let i = {
            let mut behind = lock(&self.ring.behind);
            if behind.get(room).is_some_and(|b| b.call_id > j.call_id()) { behind.remove(room) } else { None }
        };
        if let Some(i) = i {
            self.tell_live_call(room, j, i.call_id, &i.caller).await;
        }
    }

    /// This device opened `call_id`: is one of this person's others in a call of
    /// the room? Each says which, and by [`crate::which_call`] they meet in one.
    async fn ask_own_devices(&self, room: &str, call_id: [u8; 32], video: bool, from: &From) {
        let ask = Wire::Ring {
            room: room.to_owned(),
            call_id,
            video,
            since_ms: chrono::Utc::now().timestamp_millis(),
            alert: Alert::Notify.token().to_owned(),
        };
        for d in self.ring_targets(room, from, true).await.iter().filter(|d| d.voice == from.voice) {
            if let Err(e) = self.send_ring(&d.key, &d.kem, &ask, from).await {
                tracing::info!(room = %room, error = %e, "call: could not ask this person's other device whether it is in a call");
            }
        }
    }

    /// Say "busy, I am in this one" about `call_id` to whoever named it.
    async fn tell_live_call(&self, room: &str, j: &crate::call_routes::Joined, call_id: [u8; 32], to: &From) {
        let busy = Wire::Decline { room: room.to_owned(), call_id, reason: "busy".into(), live_call: Some(j.call_id()) };
        match self.send_word(to.address(), &to.kem, busy, j.me(), Duration::ZERO).await {
            Ok(_) => tracing::info!(room = %room, "call: another call of the room was named; told them the one this device is in"),
            Err(e) => tracing::info!(room = %room, error = %e, "call: could not tell the live call"),
        }
    }

    /// This node leaves `j` for the call `to`: the others in `j`, or on their way
    /// into it, hear where it goes, and by the same rule they come along. Not
    /// `caller`, who is there.
    async fn tell_where_this_goes(&self, room: &str, j: &crate::call_routes::Joined, to: [u8; 32], caller: &str) {
        let Some(book) = self.book() else { return };
        let there: BTreeSet<String> = j.attendees().into_iter().collect();
        for d in self.ring_targets(room, j.me(), true).await {
            if d.key == caller || !book.node_of_key(room, &d.voice, &d.key).is_some_and(|n| there.contains(&n)) {
                continue;
            }
            let busy = Wire::Decline { room: room.to_owned(), call_id: j.call_id(), reason: "busy".into(), live_call: Some(to) };
            if let Err(e) = self.send_word(&d.key, &d.kem, busy, j.me(), Duration::ZERO).await {
                tracing::info!(room = %room, error = %e, "call: could not tell a member of the call where this device goes");
            }
        }
    }

    /// This node waits to be let into `j`, the better of two calls, and heard of
    /// `to`. It asks who is in `j`, every [`LET_IN_WITHIN`], and waits on while
    /// somebody says that they are; when nobody does, it goes to `to`. One watch
    /// for each call, for the best other one it heard of.
    #[allow(clippy::too_many_arguments)]
    fn go_unless_let_in(&self, room: &str, j: &Arc<crate::call_routes::Joined>, to: [u8; 32], from: From, node: Option<String>, video: bool, since_ms: i64) {
        let Some(me) = self.self_arc() else { return };
        let other = Instead { to, from, node, video, since_ms };
        if !j.instead_of_it(other) {
            return;
        }
        let (room, j) = (room.to_owned(), Arc::clone(j));
        tokio::spawn(async move {
            let still = || me.current(&room).is_some_and(|c| Arc::ptr_eq(&c, &j)) && j.here() == Here::Waiting;
            for asked in 0..LET_IN_ASKS {
                if asked > 0 && !j.take_inside() {
                    break;
                }
                me.ask_who_is_in(&room, &j).await;
                tokio::time::sleep(LET_IN_WITHIN).await;
                if !still() {
                    j.no_other();
                    return;
                }
            }
            let Some(i) = j.no_other() else { return };
            tracing::info!(room = %room, "call: nobody says that they are in the older call; this device goes to the other one");
            crate::call_routes::mark_call_over(j.call_id());
            me.give_way(&room, &j, i.to, i.from, i.node, i.video, i.since_ms, "live_call").await;
        });
    }

    /// Leave this node's call `j` in `room` and join call `to` as an answer to
    /// `caller` (its node only through a binding this node opened). `why`:
    /// `both_called` (#955), `rung` (alone in a call it did not open), or
    /// `live_call` (a rung member named the room's live call). The call that
    /// gave way is over and its row says so, as when an opener leaves an
    /// empty call: a withdrawn call row is never joined. Left standing, the
    /// other member's next "call" joined this dead call id and rang nobody.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn give_way(
        &self,
        room: &str,
        j: &Arc<crate::call_routes::Joined>,
        to: [u8; 32],
        caller: From,
        node: Option<String>,
        video: bool,
        since_ms: i64,
        why: &'static str,
    ) {
        // In flight from here until the other call is joined (or could not
        // be): a join answered and a frames socket opened in between wait it
        // out (CIRISServer#1082).
        let moving = self.give_ways.begin(room);
        let caller_key = caller.address().to_owned();
        lock(&self.ring.incoming).insert(
            room.to_owned(),
            Incoming {
                call_id: to,
                caller,
                node,
                video,
                since_ms,
                heard: Instant::now(),
            },
        );
        // #955: this node's own ring is over without a word: the other side
        // dropped it (it was in its own call). Otherwise the ring's watcher
        // sees the call change and tells the members still ringing it ended.
        if why == "both_called" {
            lock(&self.ring.outgoing).remove(room);
        }
        j.replaced_by(&to, why);
        self.tell_where_this_goes(room, j, to, &caller_key).await;
        let (pen, body) = j.rejoin_terms();
        let own_row = j.call_row();
        let _ = self.leave_room(room, "replaced").await;
        if let Some(row) = own_row {
            self.withdraw_call_row(room, &pen, &row).await;
        }
        // `join_now`: `join` waits out the give-ways in flight, this one too.
        let joined = self.join_now(room, &pen, &body, Vec::new()).await;
        drop(moving);
        match joined {
            Ok(_) => {
                tracing::info!(room = %room, why, "call: joined the other call");
                // The member who named the live call may be one this node has
                // no binding for, and then nobody is on its attendee list and
                // no link is asked for. Every member of the call answers for
                // itself, so whoever this node can name is listed. And one who
                // is in an older call by now says so.
                if let Some(now) = self.current(room).filter(|n| n.call_id() == to) {
                    self.ask_who_is_in(room, &now).await;
                }
            }
            Err(e) => {
                tracing::warn!(room = %room, refusal = %e, "call: could not join the other call");
                let _ = self.ring.end_incoming(room, Some(&to), "timeout");
            }
        }
    }

    /// Decline the ring this node is hearing in `room`: tell the caller, and
    /// stop ringing here. `None` when nothing is ringing in that room.
    pub(crate) async fn decline_ring(&self, room: &str, reason: &str, from: Option<From>) -> Option<serde_json::Value> {
        let i = self.ring.end_incoming(room, None, "declined")?;
        // Declined here: pressing call afterwards starts a call, it does not
        // walk into the one just declined.
        crate::call_routes::mark_call_over(i.call_id);
        self.ring.note_past(i.call_id, Past::Declined(reason.to_owned()));
        let told = match from {
            Some(from) => {
                let msg = Wire::Decline {
                    room: room.to_owned(),
                    call_id: i.call_id,
                    reason: reason.to_owned(),
                    live_call: None,
                };
                // Told means it arrived: handed to the mesh is not told.
                self.send_word(i.caller.address(), &i.caller.kem, msg, &from, Duration::from_secs(1))
                    .await
                    .is_ok_and(|o| word_again(Some(&o)) == Again::Arrived)
            }
            None => false,
        };
        Some(json!({ "room": room, "declined": true, "call_id": hex::encode(i.call_id), "reason": reason, "caller_told": told }))
    }

    /// This node answered the ring in `room`: tell the caller (naming this
    /// device's room key; the caller seats this node only through a binding
    /// it opened for that key) and stop ringing here. Waits briefly for the envelope's outcome, so the caller knows
    /// this node before its media link opens.
    pub(crate) async fn answer_ring(&self, room: &str, from: &From) -> Option<String> {
        let i = self.ring.end_incoming(room, None, "answered")?;
        let msg = Wire::End {
            room: room.to_owned(),
            call_id: i.call_id,
            why: "answered".into(),
            joined_by: Some(from.voice.clone()),
            joined_key: from.key.clone(),
        };
        self.send_word(i.caller.address(), &i.caller.kem, msg, from, Duration::from_secs(3)).await.ok()
    }
}

/// What to do about a sent word of a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Again {
    /// The device's node took it, or a node linked to it passed it on (a room
    /// message is never kept for later).
    Arrived,
    /// Still under way.
    Wait,
    /// It did not arrive: send it again.
    Send,
    /// The other node refused it for its rate: send it again, later
    /// ([`WORD_RATE_WAIT`]).
    Later,
    /// The mesh refuses it as it is: the same again gets the same answer.
    Never,
}

fn word_again(outcome: Option<&str>) -> Again {
    match outcome {
        Some("delivered" | "held") => Again::Arrived,
        None | Some("pending") => Again::Wait,
        Some("no_route" | "expired") => Again::Send,
        Some(crate::rooms::ENVELOPE_RATE_LIMITED) => Again::Later,
        Some(_) => Again::Never,
    }
}

/// Whether some person was reached on none of their devices: a phone that is
/// off says nothing about its person while their computer rang.
fn somebody_unreached(targets: &HashMap<String, Target>, reached: &HashSet<String>) -> bool {
    let mut people: BTreeMap<&str, bool> = BTreeMap::new();
    for (k, t) in targets {
        *people.entry(t.voice.as_str()).or_default() |= t.state != "unreachable" && reached.contains(k);
    }
    people.values().any(|r| !r)
}

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0)
}

/// Whether a rung device is rung again now: its ring was not delivered
/// (`unreachable`), or "delivered" may be another device's word (`unsure`,
/// [`taken_by_another`]); the last ring went out at least
/// [`RING_RETRY_EVERY`] ago, and a retry still has time to be answered before
/// [`RING_TIMEOUT`]. A device that rings already does not ring twice.
#[must_use]
pub(crate) fn ring_again(state: &str, unsure: bool, since_sent: Duration, elapsed: Duration) -> bool {
    (state == "unreachable" || (unsure && state == "ringing")) && since_sent >= RING_RETRY_EVERY && elapsed + Duration::from_secs(3) < RING_TIMEOUT
}

/// The caller's `no_answer {why}` when the ring ran out: `unreachable` if a
/// member was never reached, else `timeout`.
#[must_use]
pub(crate) fn no_answer_why(unreached: bool) -> &'static str {
    if unreached { "unreachable" } else { "timeout" }
}

/// Whether a media leg to a rung member's node reads as that member's answer:
/// up for [`LEG_ANSWER_GRACE`], and the member did not say it is in another
/// call of the room.
#[must_use]
pub(crate) fn leg_answers(voice: Option<&str>, elsewhere: &HashSet<String>, up_for: Duration) -> bool {
    up_for >= LEG_ANSWER_GRACE && voice.is_none_or(|v| !elsewhere.contains(v))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ring_limit_counts_calls_not_envelopes() {
        let r = RingState::default();
        let now = Instant::now();
        // Ten calls in a row, each ring sent five times: every envelope of
        // the first RATE_MAX calls passes.
        for c in 0..RATE_MAX {
            let id = [u8::try_from(c).unwrap(); 32];
            for _ in 0..5 {
                assert!(r.rate_ok("v", &id, now), "call {c}: a repeat of a counted ring passes");
            }
        }
        assert!(!r.rate_ok("v", &[200; 32], now), "one call more than RATE_MAX in the window is dropped");
        assert!(r.rate_ok("w", &[200; 32], now), "another voice has its own allowance");
        assert!(r.rate_ok("v", &[200; 32], now + RATE_WINDOW), "the window moves on");
    }

    #[test]
    fn an_undelivered_ring_is_sent_again_spaced_within_the_receivers_rate() {
        let s = Duration::from_secs;
        assert!(ring_again("unreachable", false, RING_RETRY_EVERY, s(10)));
        assert!(!ring_again("unreachable", false, s(2), s(10)), "too soon after the last ring");
        assert!(!ring_again("ringing", false, RING_RETRY_EVERY, s(10)), "delivered or pending: no second ring");
        assert!(ring_again("ringing", true, RING_RETRY_EVERY, s(10)), "another device may have taken it");
        assert!(!ring_again("ringing", true, s(2), s(10)), "too soon after the last ring");
        assert!(!ring_again("declined", true, RING_RETRY_EVERY, s(10)), "a no is a no, whoever took the ring");
        assert!(!ring_again("busy", true, RING_RETRY_EVERY, s(10)));
        assert!(!ring_again("unreachable", false, RING_RETRY_EVERY, RING_TIMEOUT - s(1)), "no time left to answer");
        // The first ring and every retry in one ring fit the receiver's limit.
        let rings = 1 + RING_TIMEOUT.as_secs() / RING_RETRY_EVERY.as_secs();
        assert!(usize::try_from(rings).unwrap() <= RATE_MAX, "{rings} rings in one ring > RATE_MAX");
        assert!(RING_TIMEOUT <= RATE_WINDOW);
    }

    /// An answer goes out again only while this node is in that call, and "busy"
    /// only while it is in the call it names. A plain no and an end stay true.
    #[test]
    fn a_word_that_is_no_longer_true_is_not_sent_again() {
        let (a, b) = ([1u8; 32], [2u8; 32]);
        let end = |why: &str, key: Option<&str>| Wire::End {
            room: "r".into(),
            call_id: a,
            why: why.into(),
            joined_by: Some("bob".into()),
            joined_key: key.map(str::to_owned),
        };
        let mine = Some("bob-phone");
        assert!(still_true(&end("answered", mine), mine, Some(&a), false), "in the call it answered");
        assert!(still_true(&end("answered", mine), mine, None, true), "it is joining it");
        assert!(!still_true(&end("answered", mine), mine, None, false), "it hung up: the answer is over");
        assert!(!still_true(&end("answered", mine), mine, Some(&b), false), "it is in another call");
        assert!(still_true(&end("answered", Some("ann-phone")), mine, None, false), "somebody else answered: the ring is over");
        assert!(still_true(&end("cancelled", None), mine, None, false));
        let no = |live| Wire::Decline { room: "r".into(), call_id: a, reason: "busy".into(), live_call: live };
        assert!(still_true(&no(None), mine, None, false), "a no is a no");
        assert!(still_true(&no(Some(b)), mine, Some(&b), false));
        assert!(!still_true(&no(Some(b)), mine, None, false), "the call it names as live is over for it");
    }

    /// The person's first device has the voice as its key, and a later device
    /// answers for the voice too; a later device's own key is its alone.
    #[test]
    fn only_a_first_device_with_a_later_one_beside_it_is_unsure() {
        let d = |voice: &str, key: &str| SeatedDevice { voice: voice.into(), key: key.into(), kem: Vec::new() };
        let seated = [d("bob", "bob"), d("bob", "bob-laptop"), d("ann", "ann")];
        assert!(taken_by_another("bob", &seated), "the laptop answers for bob as well");
        assert!(!taken_by_another("bob-laptop", &seated));
        assert!(!taken_by_another("ann", &seated), "one device: delivered is delivered");
    }

    /// A copy of a ring does not ring again after a no, nor just after the
    /// ring ended; a later ring of a call that only ended does.
    #[test]
    fn a_ring_that_is_over_here_does_not_start_again_from_a_copy() {
        let r = RingState::default();
        let now = Instant::now();
        assert_eq!(r.past_of(&[1; 32], now), None);
        r.note_past([1; 32], Past::Declined("busy".into()));
        r.note_past([2; 32], Past::Ended);
        let later = Instant::now() + LATE_COPY + Duration::from_secs(1);
        assert_eq!(r.past_of(&[1; 32], later), Some(Past::Declined("busy".into())), "a no stands");
        assert_eq!(r.past_of(&[2; 32], Instant::now()), Some(Past::Ended));
        assert_eq!(r.past_of(&[2; 32], later), None, "rung again in the same call, later");
        for n in 3..60 {
            r.note_past([n; 32], Past::Ended);
        }
        assert_eq!(r.past_of(&[1; 32], later), None, "only the last ones are kept");
    }

    #[test]
    fn an_answer_with_no_route_is_sent_again_and_a_delivered_one_is_not() {
        assert_eq!(word_again(Some("no_route")), Again::Send, "a new room: the route is named by rows still under way");
        assert_eq!(word_again(Some("expired")), Again::Send);
        assert_eq!(word_again(Some("rate_limited")), Again::Later, "the other node's budget is spent: again, but later");
        assert!(WORD_RATE_WAIT > WORD_RETRY_EVERY && WORD_RATE_WAIT < WORD_RETRY_FOR);
        assert_eq!(word_again(None), Again::Wait, "no second copy of one still under way");
        assert_eq!(word_again(Some("delivered")), Again::Arrived);
        assert_eq!(word_again(Some("held")), Again::Arrived, "passed on by a node between the two");
        assert_eq!(word_again(Some("invalid")), Again::Never);
        // A refused claim to a room key is asked again after 30 s at edge.
        assert!(WORD_RETRY_FOR > Duration::from_secs(30));
    }

    #[test]
    fn a_ring_that_ran_out_says_whether_a_member_was_never_reached() {
        assert_eq!(no_answer_why(true), "unreachable");
        assert_eq!(no_answer_why(false), "timeout");
        for w in ["declined", "timeout", "unreachable"] {
            assert!(NO_ANSWER_WHYS.contains(&w));
        }
    }

    fn target(voice: &str, state: &'static str) -> Target {
        Target { voice: voice.into(), state, id: [0; 16] }
    }

    #[test]
    fn a_person_with_two_devices_is_one_line_in_the_ring() {
        let t = [target("ana", "ringing"), target("ana", "unreachable"), target("bo", "unreachable"), target("cy", "declined"), target("cy", "unreachable")];
        let seen = by_person(t.iter());
        assert_eq!(seen.len(), 3);
        assert_eq!(seen["ana"], "ringing", "one of her devices rings");
        assert_eq!(seen["bo"], "unreachable");
        assert_eq!(seen["cy"], "declined", "said once, for every device");
    }

    #[test]
    fn a_second_device_that_is_off_does_not_make_its_person_unreachable() {
        let mut t = HashMap::from([
            ("a1".to_owned(), target("ana", "ringing")),
            ("a2".to_owned(), target("ana", "unreachable")),
        ]);
        let reached = HashSet::from(["a1".to_owned()]);
        assert!(!somebody_unreached(&t, &reached), "her phone rang; her computer is off");
        t.insert("b1".to_owned(), target("bo", "ringing"));
        assert!(somebody_unreached(&t, &reached), "bo's ring was never delivered");
    }

    #[test]
    fn who_answered_is_not_who_says_so() {
        let cleo = From { voice: "cleo".into(), key: Some("cleo's phone".into()), kem: vec![] };
        assert!(speaks_of_itself(&cleo, Some("cleo"), Some("cleo's phone")), "I am in it");
        assert!(!speaks_of_itself(&cleo, Some("ada"), Some("ada's phone")), "Ada's phone answered, stop ringing");
        assert!(!speaks_of_itself(&cleo, Some("cleo"), Some("cleo's laptop")), "my laptop did");
        let older = From { key: None, ..cleo };
        assert!(speaks_of_itself(&older, Some("cleo"), None) && speaks_of_itself(&older, None, None), "an older node's own answer");
        assert!(!speaks_of_itself(&older, Some("ada"), None));
    }

    #[test]
    fn a_message_without_a_device_key_is_answered_at_the_voice() {
        let from = From { voice: "v".into(), key: None, kem: vec![1, 2] };
        let msg = Wire::End { room: "r".into(), call_id: [7; 32], why: "answered".into(), joined_by: Some("v".into()), joined_key: None };
        let pt = msg.encode(&from);
        let v = cde::decode(&pt).unwrap();
        assert!(v.get_text("from_key").is_none() && v.get_text("joined_key").is_none(), "nothing named, no key");
        let (back, f) = Wire::decode(&pt).unwrap();
        assert_eq!((back, f.address()), (msg, "v"));
        assert_eq!(From { key: Some("k".into()), ..from }.address(), "k", "a device is answered at its own key");
    }

    #[test]
    fn a_leg_is_an_answer_only_after_the_grace_and_not_from_a_member_in_another_call() {
        let mut elsewhere = HashSet::new();
        let up = LEG_ANSWER_GRACE + Duration::from_millis(1);
        assert!(leg_answers(Some("b"), &elsewhere, up), "an older member that joined by the call row");
        assert!(!leg_answers(Some("b"), &elsewhere, Duration::from_secs(1)), "a fresh leg is not yet an answer");
        elsewhere.insert("b".to_owned());
        assert!(!leg_answers(Some("b"), &elsewhere, up), "b said it is in another call");
        assert!(leg_answers(Some("c"), &elsewhere, up));
    }

    #[test]
    fn a_decline_names_the_live_call_and_a_decoder_ignores_keys_it_does_not_know() {
        let from = From { voice: "v".into(), key: Some("k".into()), kem: vec![1, 2] };
        let busy = Wire::Decline { room: "r".into(), call_id: [7; 32], reason: "busy".into(), live_call: Some([9; 32]) };
        let (back, _) = Wire::decode(&busy.encode(&from)).unwrap();
        assert_eq!(back, busy);
        let plain = Wire::Decline { room: "r".into(), call_id: [7; 32], reason: "busy".into(), live_call: None };
        let v = cde::decode(&plain.encode(&from)).unwrap();
        assert!(v.get_text("live_call").is_none(), "no live call, no key");
        // The decoder reads known keys and ignores the rest: a released node
        // (the same decoder without `live_call`) reads the busy as a busy. A
        // key no build knows is ignored the same way.
        let mut m: Vec<(&str, Value)> = vec![
            ("v", Value::Uint(1)),
            ("op", Value::Text("decline".into())),
            ("room", Value::Text("r".into())),
            ("call_id", Value::Bytes(vec![7; 32])),
            ("reason", Value::Text("busy".into())),
            ("from_voice", Value::Text("v".into())),
            ("from_kem", Value::Bytes(vec![1, 2])),
        ];
        m.push(("zz_unknown", Value::Bytes(vec![1; 32])));
        let (w, _) = Wire::decode(&cde::encode(&crate::rooms::map(m))).unwrap();
        assert_eq!(w, plain);
    }

    /// What a device can show goes to the others as a word of its own. It says
    /// no more than codec and height, is about one call, and only while this
    /// device is in it.
    #[test]
    fn what_a_device_can_show_is_a_word_of_its_own() {
        let from = From { voice: "v".into(), key: Some("k".into()), kem: vec![1, 2] };
        let shows = Some(vec![Show { codec: "h264", max_height: 2160 }, Show { codec: "av1", max_height: 720 }]);
        let w = Wire::Shows { room: "r".into(), call_id: [7; 32], at_ms: 9, shows, people: Some(4) };
        let (back, f) = Wire::decode(&w.encode(&from)).unwrap();
        assert_eq!((&back, f.address(), back.room()), (&w, "k", "r"));
        assert!(still_true(&w, Some("k"), Some(&[7; 32]), false));
        assert!(!still_true(&w, Some("k"), Some(&[8; 32]), false) && !still_true(&w, Some("k"), None, true), "said again in no other call");
        for said in [Some(vec![]), None] {
            let w = Wire::Shows { room: "r".into(), call_id: [7; 32], at_ms: 9, shows: said, people: None };
            assert_eq!(Wire::decode(&w.encode(&from)).unwrap().0, w, "that it can show nothing is not the same as saying nothing");
        }
        // From somebody else: more than one node would send, and what this one
        // has no word for.
        let entry = |c: &str, h: u64| crate::rooms::map(vec![("codec", t(c)), ("max_height", Value::Uint(h))]);
        let mut many: Vec<Value> = (0..40).map(|h| entry("h264", 100 + h)).collect();
        many.insert(0, entry("h999", 1));
        let m = |shows: Value| cde::encode(&crate::rooms::map(vec![
            ("v", Value::Uint(1)), ("op", t("shows")), ("room", t("r")), ("call_id", Value::Bytes(vec![7; 32])), ("at_ms", Value::Uint(1)),
            ("from_voice", t("v")), ("from_kem", Value::Bytes(vec![1])), ("shows", shows),
        ]));
        let Some((Wire::Shows { shows, people, .. }, _)) = Wire::decode(&m(Value::Array(many))) else { panic!("it is read") };
        assert_eq!(people, None, "a word without the number");
        assert_eq!(shows, Some(vec![Show { codec: "h264", max_height: 114 }]), "only the first ones are read");
        assert!(Wire::decode(&m(t("h264"))).is_none(), "no list");
    }

    #[test]
    fn a_ring_map_names_no_node_and_a_map_with_a_dek_is_no_ring() {
        let from = From { voice: "v".into(), key: Some("k".into()), kem: vec![1, 2] };
        let w = Wire::Ring { room: "r".into(), call_id: [7; 32], video: false, since_ms: 1, alert: "ring".into() };
        let pt = w.encode(&from);
        let v = cde::decode(&pt).unwrap();
        assert!(v.get_text("from_node").is_none());
        for k in ["v", "op", "room", "call_id", "from_voice", "from_kem", "video", "since_ms", "alert"] {
            assert!(v.get_text(k).is_some(), "{k}");
        }
        let mut m: Vec<(&str, Value)> = vec![
            ("v", Value::Uint(1)),
            ("op", Value::Text("ring".into())),
            ("room", Value::Text("r".into())),
            ("call_id", Value::Bytes(vec![7; 32])),
            ("from_voice", Value::Text("v".into())),
            ("from_kem", Value::Bytes(vec![1, 2])),
        ];
        assert!(Wire::decode(&cde::encode(&crate::rooms::map(m.clone()))).is_some());
        m.push(("dek", Value::Bytes(vec![0; 32])));
        assert!(Wire::decode(&cde::encode(&crate::rooms::map(m))).is_none());
    }
}
