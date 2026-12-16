//! **Ringing** (0.5.255, restored at 0.6 rev 7 on edge 47): when someone
//! starts a call in a room with no call live, every other member is told,
//! and the person's app rings while it is running.
//!
//! Ringing is **transient call control, never a row** (the Constitution's
//! reading, 2026-11-27): nothing folds over a ring, a decline or a timeout.
//! On edge 47 (the rulings of 2026-11-30, final at rev 8):
//! 1. a ring is a SEALED ENVELOPE (`MeshHandle::send_sealed`, scope
//!    `RoomBody`: never accepted from a stranger, never held) addressed to
//!    each other member's ROOM KEY (its voice's thumbprint, never an
//!    identity), sealed exactly as a room wrap is: HPKE base mode, X-Wing /
//!    HKDF-SHA256 / AES-256-GCM, to the recipient room key's
//!    `kem_xwing_pubkey`, info `CEG-room-wrap/2` (`ROOM_WRAP_INFO`), EMPTY
//!    aad, with a short ttl ([`RING_TTL_S`]). The sealed map carries no
//!    `dek`. It is never a row; a missed ring is a notice on the device;
//! 2. inside the seal, one CDE map [`Wire`]: `v`, `op` (`ring|end|decline`),
//!    `room`, `call_id`, `from_voice`, `from_kem`; a ring adds `video`,
//!    `since_ms`, `alert`; an end adds `why` and `joined_by?` (the answering
//!    ROOM KEY); a decline adds `reason` and `live_call?`. No node is
//!    named in it;
//! 2a. A RING AUTHENTICATES NOTHING. It is never trusted for identity and
//!    never read for a node: the node a room key reaches is only the one a
//!    binding this node opened names ([`crate::room_binding`]). A room key
//!    with no opened binding is rung through this ordinary room delivery and
//!    gets no direct media link;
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
//! An `end {why: "answered", joined_by}` goes both ways: the callee sends it
//! to the caller's voice when it answers (naming its own room key; the caller
//! seats the node its own opened binding for that room key names, if any),
//! and the caller sends it to every voice it rang when the ring is over.
//!
//! Locally, `GET /v1/calls/events` (SSE) carries `call_ringing`, `call_notice`
//! and `call_ring_ended`; `GET /v1/calls/ringing` lists the rings live now;
//! `POST /v1/chat/{room}/call/decline {reason}` declines. The caller's frames
//! socket gets `ringing {members}`, `declined`, `no_answer`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use ciris_edge::mesh::frame::SealedScope;
use ciris_edge::rooms::keys::{RecipientKey, Rooms};
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::room::ROOM_WRAP_INFO;
use serde_json::json;

use crate::call_routes::Calls;

/// A ring envelope's ttl, seconds.
pub const RING_TTL_S: u32 = 45;
/// How long a join waits for another member's media before deciding the call
/// was not live and alerting the room.
pub const ALERT_SETTLE: Duration = Duration::from_millis(2500);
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
/// At most this many rings from one voice per [`RATE_WINDOW`].
pub const RATE_MAX: usize = 6;
/// The receiver rate's window.
pub const RATE_WINDOW: Duration = Duration::from_secs(60);

/// The decline reasons a client may give.
pub const DECLINE_REASONS: [&str; 2] = ["declined", "busy"];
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
    pub const fn default_for(people_in_room: usize) -> Self {
        if people_in_room <= crate::call_routes::CALL_MAX_PEOPLE {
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
    /// voice when it answers (`why: answered`, `joined_by` the answering
    /// room key).
    End {
        room: String,
        call_id: [u8; 32],
        why: String,
        joined_by: Option<String>,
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
}

/// Who a ring message says sent it: a voice in the room and that voice's
/// X-Wing key (so the receiver can answer). Claimed, never authenticated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct From {
    pub voice: String,
    pub kem: Vec<u8>,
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
            Self::Ring { room, .. } | Self::End { room, .. } | Self::Decline { room, .. } => room,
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
    /// The caller's node, only through a binding this node opened for the
    /// caller's room key (never from the ring).
    pub(crate) node: Option<String>,
    video: bool,
    since_ms: i64,
    heard: Instant,
}

/// A ring this node is making: who it rang and how each answered.
#[derive(Debug, Default)]
pub(crate) struct Outgoing {
    call_id: [u8; 32],
    /// rung voice → `ringing | busy | declined | unreachable`, and the
    /// envelope id that carried the ring.
    targets: HashMap<String, (&'static str, [u8; 16])>,
    over: bool,
    answered_by: Option<String>,
    /// Rung voices that said they are in another call of the room: a leg to
    /// their node is not an answer.
    elsewhere: HashSet<String>,
}

/// This node's ringing state (one per [`Calls`]).
pub(crate) struct RingState {
    incoming: StdMutex<HashMap<String, Incoming>>,
    outgoing: StdMutex<HashMap<String, Outgoing>>,
    rate: StdMutex<HashMap<String, VecDeque<Instant>>>,
    bus: tokio::sync::broadcast::Sender<serde_json::Value>,
}

impl Default for RingState {
    fn default() -> Self {
        Self {
            incoming: StdMutex::new(HashMap::new()),
            outgoing: StdMutex::new(HashMap::new()),
            rate: StdMutex::new(HashMap::new()),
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

    fn rate_ok(&self, sender: &str, now: Instant) -> bool {
        let mut r = lock(&self.rate);
        let q = r.entry(sender.to_owned()).or_default();
        while q
            .front()
            .is_some_and(|t| now.duration_since(*t) >= RATE_WINDOW)
        {
            q.pop_front();
        }
        if q.len() >= RATE_MAX {
            return false;
        }
        q.push_back(now);
        true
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
        if let Some(i) = &gone {
            self.publish(ended_json(room, &i.call_id, why));
        }
        gone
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
                o.targets
                    .iter()
                    .map(|(k, (s, _))| json!({ "member": k, "person": k, "state": s }))
                    .collect()
            })
            .unwrap_or_default();
        serde_json::Value::Array(rows)
    }
}

// ─── the wire: send and receive ──────────────────────────────────────────────

impl Calls {
    /// Seal `msg` to `voice` (its `kem`) and hand it to the mailbox as a
    /// `RoomBody`. Returns the envelope id.
    pub(crate) async fn send_ring(&self, voice: &str, kem: &[u8], msg: &Wire, from: &From) -> Result<[u8; 16], String> {
        let rcpt = ciris_verify_core::edition2::identity_ref_thumbprint(voice)
            .ok_or_else(|| "the voice is not an identity reference".to_owned())?;
        let rk = RecipientKey::from_bytes(kem).map_err(|e| format!("voice key: {e}"))?;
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

    /// One delivered envelope: open it as a ring under a voice held here, or
    /// leave it (an invitation is the rooms code's).
    pub(crate) async fn on_envelope(&self, rcpt: [u8; 32], bytes: &[u8]) {
        let Some((group, sk, my_voice)) = self.rooms.voice_secret(&rcpt).await else {
            return;
        };
        let Ok(pt) = Rooms::open_sealed(&sk, ROOM_WRAP_INFO.as_bytes(), bytes) else {
            return;
        };
        let Some((msg, from)) = Wire::decode(&pt) else {
            tracing::info!("call: a ring envelope did not decode");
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
        // The sender's node: only a binding this node opened for its room
        // key names one. The ring itself names none and proves nothing.
        let node = self.rooms.node_of_room_key(&group, &from.voice).await;
        if let (Some(b), Some(n)) = (self.book(), &node) {
            b.seat(&group, n, &from.voice);
        }
        match msg {
            Wire::Ring {
                room,
                call_id,
                video,
                since_ms,
                alert,
            } => {
                if !self.ring.rate_ok(&from.voice, Instant::now()) {
                    tracing::info!(room = %room, "call: rung too often by one voice; dropped");
                    return;
                }
                if let Some(j) = self.current(&room) {
                    // Already in this room's call: nothing to ring. Unless
                    // both members pressed call at once (#955): each opened a
                    // call before the other's ring arrived, and each would sit
                    // alone in its own until the ring ran out. The opener of
                    // the HIGHER call id leaves its call and answers this one.
                    // A member alone in a call it did not open (the others
                    // left it) answers the ring too.
                    let alone = j.others_linked().is_empty() && j.attendees().len() <= 1;
                    if !answers_other_ring(j.opened(), alone, &j.call_id(), &call_id)
                        || Alert::parse(&alert) == Some(Alert::Notify)
                    {
                        // This node's call stays. In a room of two the other
                        // call, when its id is the higher, is the one that
                        // gives way (`yields_to_other_call`): it is over, and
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
                            let here = Wire::End {
                                room: room.clone(),
                                call_id,
                                why: "answered".into(),
                                joined_by: Some(j.me().voice.clone()),
                            };
                            if let Err(e) = self.send_ring(&from.voice, &from.kem, &here, j.me()).await {
                                tracing::info!(room = %room, error = %e, "call: could not tell a member this node is in the call");
                            }
                            if let Some(n) = &node {
                                self.member_joined(&room, n).await;
                            }
                        } else {
                            let busy = Wire::Decline {
                                room: room.clone(),
                                call_id,
                                reason: "busy".into(),
                                live_call: Some(j.call_id()),
                            };
                            match self.send_ring(&from.voice, &from.kem, &busy, j.me()).await {
                                Ok(_) => tracing::info!(room = %room, "call: rung for another call while in a live call; told the caller the live call"),
                                Err(e) => tracing::info!(room = %room, error = %e, "call: could not tell the caller the live call"),
                            }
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
                    self.ring.publish(json!({
                        "type": "call_notice",
                        "room": room,
                        "call_id": hex::encode(call_id),
                        "by": { "member": from.voice, "node": node, "person": from.voice },
                        "video": video,
                        "since_ms": since_ms,
                    }));
                    return;
                }
                let i = Incoming {
                    call_id,
                    caller: from,
                    node,
                    video,
                    since_ms,
                    heard: Instant::now(),
                };
                let fresh = {
                    let mut map = lock(&self.ring.incoming);
                    let same = map
                        .get(&room)
                        .is_some_and(|o| o.call_id == i.call_id && o.caller == i.caller && o.node == i.node);
                    map.insert(room.clone(), i.clone());
                    !same
                };
                if fresh {
                    tracing::info!(room = %room, "call: ringing");
                    self.ring.publish(ringing_json(&room, &i));
                    let me = self.self_arc();
                    tokio::spawn(async move {
                        tokio::time::sleep(RING_STALE_AFTER).await;
                        if let Some(c) = me {
                            let _ = c.ring.end_incoming(&room, Some(&i.call_id), "timeout");
                        }
                    });
                }
            }
            Wire::End {
                room,
                call_id,
                why,
                joined_by,
            } => {
                // A callee's answer to this node's ring: its room key is
                // `answered_by`; its node is seated on the call's roster only
                // through a binding this node opened (above).
                {
                    let mut o = lock(&self.ring.outgoing);
                    if let Some(out) = o.get_mut(&room) {
                        if out.call_id == call_id && why == "answered" {
                            out.answered_by = joined_by.clone().or_else(|| Some(from.voice.clone()));
                        }
                    }
                }
                if why == "answered" {
                    if let Some(j) = self.current(&room).filter(|j| j.call_id() == call_id) {
                        j.mark_answered();
                    }
                    if let Some(n) = &node {
                        self.member_joined(&room, n).await;
                    }
                }
                let why = match (why.as_str(), joined_by.as_deref()) {
                    ("answered", Some(j)) if j != my_voice => "answered_elsewhere",
                    (w, _) if END_WHYS.contains(&w) => END_WHYS
                        .iter()
                        .find(|x| **x == w)
                        .copied()
                        .unwrap_or("cancelled"),
                    _ => "cancelled",
                };
                // The caller stopped ringing with nobody in the call: that
                // call is over. (Answered, here or elsewhere, is a live call.)
                if !matches!(why, "answered" | "answered_elsewhere") {
                    crate::call_routes::mark_call_over(call_id);
                }
                let _ = self.ring.end_incoming(&room, Some(&call_id), why);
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
                let hit = {
                    let mut map = lock(&self.ring.outgoing);
                    match map.get_mut(&room) {
                        Some(o) if o.call_id == call_id && o.targets.contains_key(&from.voice) => {
                            let s: &'static str = if reason == "busy" { "busy" } else { "declined" };
                            if let Some(e) = o.targets.get_mut(&from.voice) {
                                e.0 = s;
                            }
                            if live_call.is_some() {
                                o.elsewhere.insert(from.voice.clone());
                            }
                            true
                        }
                        _ => false,
                    }
                };
                // The member is in another call of the room. This node opened
                // the rung call and nobody answered it: it leaves it and joins
                // the live one (whether or not its ring is still running).
                let switch = live_call.and_then(|live| {
                    self.current(&room)
                        .filter(|j| switches_to_live_call(j.opened(), j.was_answered(), &j.call_id(), &call_id, &live))
                        .map(|j| (j, live))
                });
                if let Some((j, live)) = switch {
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

    /// Start ringing the room for this node's new call: every other voice on
    /// the room's roster. `targets` adds voices the caller names (with their
    /// keys) beyond the roster.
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
            // Was the call live already? Another member that joined it within
            // ALERT_SETTLE (its `end {answered}`) says so; then this join
            // alerts nobody. A leg alone does not: edge links the members of
            // the ROOM, and a member in another call of the room must hear
            // this ring to say which call is live (`decline {busy,
            // live_call}`).
            let settle = Instant::now();
            while settle.elapsed() < ALERT_SETTLE {
                match me.current(&room) {
                    None => return,
                    Some(j) if j.was_answered() => {
                        me.notify_caller(&room, json!({ "type": "not_alerted", "why": "call_live" }));
                        return;
                    }
                    Some(_) => tokio::time::sleep(Duration::from_millis(250)).await,
                }
            }
            let mut to = me.ring_targets(&room, &from.voice).await;
            for (v, k) in extra {
                if !to.iter().any(|(x, _)| *x == v) {
                    to.push((v, k));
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
            for (v, kem) in &to {
                let state: (&'static str, [u8; 16]) = match me.send_ring(v, kem, &ring, &from).await {
                    Ok(id) => ("ringing", id),
                    Err(e) => {
                        tracing::info!(room = %room, error = %e, "call: a ring could not be sent");
                        ("unreachable", [0; 16])
                    }
                };
                targets.insert(v.clone(), state);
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
            // The envelope outcomes: `no_route` is unreachable.
            tokio::time::sleep(Duration::from_millis(1500)).await;
            me.read_outcomes(&room);
            let view = me.ring.members_view(&room);
            if alert == Alert::Notify {
                lock(&me.ring.outgoing).remove(&room);
                me.notify_caller(&room, json!({ "type": "notified", "members": view }));
                return;
            }
            me.notify_caller(&room, json!({ "type": "ringing", "members": view }));
            me.watch_ring(room, call_id, from, to, ring).await;
        });
    }

    /// The voices to ring in `room`: every other voice on the room's roster
    /// as persist seats it, with its `kem_xwing_pubkey` held here.
    pub(crate) async fn ring_targets(&self, room: &str, mine: &str) -> Vec<(String, Vec<u8>)> {
        let roster = match self.rooms.view(room).await {
            Ok(Some(v)) => v.roster,
            _ => return Vec::new(),
        };
        let mut out = Vec::new();
        for v in roster.into_iter().filter(|v| v != mine) {
            match self.rooms.voice_kem_of(&v).await {
                Some(k) => out.push((v, k)),
                None => tracing::info!(room, voice = %v, "call: no kem_xwing_pubkey held for a voice; not rung"),
            }
        }
        out
    }

    fn read_outcomes(&self, room: &str) {
        let mut map = lock(&self.ring.outgoing);
        if let Some(o) = map.get_mut(room) {
            for (state, id) in o.targets.values_mut() {
                if *state == "ringing" {
                    if let Some(out) = self.rooms.envelope_outcome(id) {
                        if out == "no_route" || out == "expired" {
                            *state = "unreachable";
                        }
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
        to: Vec<(String, Vec<u8>)>,
        ring: Wire,
    ) {
        let started = Instant::now();
        // When each target's latest ring envelope was sent, and the targets
        // whose ring was delivered at least once.
        let mut sent_at: HashMap<String, Instant> = to.iter().map(|(v, _)| (v.clone(), started)).collect();
        let mut reached: HashSet<String> = HashSet::new();
        // When each linked member's leg was first seen up during this ring.
        let mut leg_since: HashMap<String, Instant> = HashMap::new();
        let (why, joined_by) = loop {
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
                j.mark_answered();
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
                j.mark_answered();
                break ("answered", voice);
            }
            self.read_outcomes(&room);
            // Delivered rings, and the targets to ring again: a ring that
            // found no route is not the member's answer (field 2026-12-14:
            // the ring ended "cancelled" 7 s in, the caller still in the call,
            // and the callee reached the same call over the relay 13 s later).
            let again: Vec<String> = {
                let map = lock(&self.ring.outgoing);
                let Some(o) = map.get(&room) else { return };
                for (v, (_, id)) in &o.targets {
                    if self.rooms.envelope_outcome(id).as_deref() == Some("delivered") {
                        reached.insert(v.clone());
                    }
                }
                o.targets
                    .iter()
                    .filter(|(v, (s, _))| {
                        let since = sent_at.get(*v).map_or(RING_RETRY_EVERY, |t| t.elapsed());
                        ring_again(s, since, started.elapsed())
                    })
                    .map(|(v, _)| v.clone())
                    .collect()
            };
            for v in again {
                let Some((_, kem)) = to.iter().find(|(x, _)| *x == v) else { continue };
                sent_at.insert(v.clone(), Instant::now());
                match self.send_ring(&v, kem, &ring, &from).await {
                    Ok(id) => {
                        tracing::info!(room = %room, "call: a ring that was not delivered is sent again");
                        if let Some(o) = lock(&self.ring.outgoing).get_mut(&room) {
                            if let Some(e) = o.targets.get_mut(&v) {
                                *e = ("ringing", id);
                            }
                        }
                    }
                    Err(e) => tracing::info!(room = %room, error = %e, "call: a ring could not be sent again"),
                }
            }
            let (still, any_declined, unreached) = lock(&self.ring.outgoing).get(&room).map_or((false, false, false), |o| {
                (
                    o.targets.values().any(|(s, _)| *s == "ringing" || *s == "unreachable"),
                    o.targets.values().any(|(s, _)| *s == "declined" || *s == "busy"),
                    o.targets.iter().any(|(v, (s, _))| *s == "unreachable" || !reached.contains(v)),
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
                .filter(|(_, (s, _))| *s == "ringing")
                .map(|(k, _)| k.clone())
                .collect();
            map.remove(&room);
            r
        };
        let end = Wire::End {
            room: room.clone(),
            call_id,
            why: why.to_owned(),
            joined_by,
        };
        for (v, kem) in to.iter().filter(|(v, _)| rung.contains(v)) {
            let _ = self.send_ring(v, kem, &end, &from).await;
        }
        tracing::info!(room = %room, why, "call: ringing over");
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
        let (pen, body) = j.rejoin_terms();
        let own_row = j.call_row();
        let _ = self.leave_room(room, "replaced").await;
        if let Some(row) = own_row {
            self.withdraw_call_row(room, &pen, &row).await;
        }
        match self.join(room, &pen, &body, Vec::new()).await {
            Ok(_) => {
                tracing::info!(room = %room, why, "call: joined the other call");
                // The member who named the live call may be one this node has
                // no binding for, and then nobody is on its attendee list and
                // no link is asked for. Every member of the call answers for
                // itself, so whoever this node can name is listed.
                if why == "live_call" {
                    if let Some(now) = self.current(room).filter(|n| n.call_id() == to) {
                        self.ask_who_is_in(room, &now).await;
                    }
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
        let told = match from {
            Some(from) => {
                let msg = Wire::Decline {
                    room: room.to_owned(),
                    call_id: i.call_id,
                    reason: reason.to_owned(),
                    live_call: None,
                };
                self.send_ring(&i.caller.voice, &i.caller.kem, &msg, &from).await.is_ok()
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
        };
        let id = self.send_ring(&i.caller.voice, &i.caller.kem, &msg, from).await.ok()?;
        for _ in 0..30 {
            if let Some(o) = self.rooms.envelope_outcome(&id) {
                return Some(o);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        Some("pending".into())
    }
}

/// Both members opened a call in one room (#955): whether THIS node's call
/// gives way to the one it just heard a ring for. Only a call this node
/// opened and is still alone in; the lower call id stays, so the two nodes
/// decide the same way without a further message.
#[must_use]
pub(crate) fn yields_to_other_call(opened: bool, alone: bool, own: &[u8; 32], other: &[u8; 32]) -> bool {
    opened && alone && other < own
}

/// A ring for `other` reaches a node in call `own` of the same room: whether
/// it leaves its call and answers. The #955 rule for a call this node opened;
/// a call it did NOT open and is alone in (everyone else left it) is a dead
/// call, and it answers the ring.
#[must_use]
pub(crate) fn answers_other_ring(opened: bool, alone: bool, own: &[u8; 32], other: &[u8; 32]) -> bool {
    own != other && (yields_to_other_call(opened, alone, own, other) || (!opened && alone))
}

/// A rung member answered `busy` naming `live`, the call it is in: whether
/// this node, in call `own`, leaves it and joins `live`. Only when the busy
/// is about this node's call `own` (`rung`), this node opened it, and nobody
/// answered it.
#[must_use]
pub(crate) fn switches_to_live_call(opened: bool, answered: bool, own: &[u8; 32], rung: &[u8; 32], live: &[u8; 32]) -> bool {
    opened && !answered && own == rung && live != own
}

/// Whether a rung member is rung again now: its ring was not delivered
/// (`unreachable`), the last ring went out at least [`RING_RETRY_EVERY`] ago,
/// and a retry still has time to be answered before [`RING_TIMEOUT`].
#[must_use]
pub(crate) fn ring_again(state: &str, since_sent: Duration, elapsed: Duration) -> bool {
    state == "unreachable" && since_sent >= RING_RETRY_EVERY && elapsed + Duration::from_secs(3) < RING_TIMEOUT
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
    fn of_two_calls_opened_at_once_exactly_one_gives_way() {
        let (lo, hi) = ([1u8; 32], [2u8; 32]);
        assert!(yields_to_other_call(true, true, &hi, &lo), "the higher id's opener answers the other");
        assert!(!yields_to_other_call(true, true, &lo, &hi), "the lower id's opener stays");
        assert!(!yields_to_other_call(false, true, &hi, &lo), "a member who joined a call is not its opener");
        assert!(!yields_to_other_call(true, false, &hi, &lo), "a call somebody already joined stays");
        assert!(!yields_to_other_call(true, true, &lo, &lo), "the same call is no second call");
    }

    #[test]
    fn an_undelivered_ring_is_sent_again_spaced_within_the_receivers_rate() {
        let s = Duration::from_secs;
        assert!(ring_again("unreachable", RING_RETRY_EVERY, s(10)));
        assert!(!ring_again("unreachable", s(2), s(10)), "too soon after the last ring");
        assert!(!ring_again("ringing", RING_RETRY_EVERY, s(10)), "delivered or pending: no second ring");
        assert!(!ring_again("declined", RING_RETRY_EVERY, s(10)));
        assert!(!ring_again("unreachable", RING_RETRY_EVERY, RING_TIMEOUT - s(1)), "no time left to answer");
        // The first ring and every retry in one ring fit the receiver's limit.
        let rings = 1 + RING_TIMEOUT.as_secs() / RING_RETRY_EVERY.as_secs();
        assert!(usize::try_from(rings).unwrap() <= RATE_MAX, "{rings} rings in one ring > RATE_MAX");
        assert!(RING_TIMEOUT <= RATE_WINDOW);
    }

    #[test]
    fn a_ring_that_ran_out_says_whether_a_member_was_never_reached() {
        assert_eq!(no_answer_why(true), "unreachable");
        assert_eq!(no_answer_why(false), "timeout");
        for w in ["declined", "timeout", "unreachable"] {
            assert!(NO_ANSWER_WHYS.contains(&w));
        }
    }

    #[test]
    fn a_member_alone_in_a_call_it_did_not_open_answers_a_ring_for_another() {
        let (lo, hi) = ([1u8; 32], [2u8; 32]);
        assert!(answers_other_ring(false, true, &lo, &hi), "joined, everyone else left: a dead call");
        assert!(answers_other_ring(false, true, &hi, &lo));
        assert!(!answers_other_ring(false, false, &lo, &hi), "joined, with others in it: stays");
        assert!(!answers_other_ring(false, true, &lo, &lo), "the same call is no other call");
        // The #955 rule is unchanged for a call this node opened.
        assert!(answers_other_ring(true, true, &hi, &lo));
        assert!(!answers_other_ring(true, true, &lo, &hi));
        assert!(!answers_other_ring(true, false, &hi, &lo));
    }

    #[test]
    fn a_caller_joins_the_live_call_only_for_its_own_unanswered_call() {
        let (own, live, other) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        assert!(switches_to_live_call(true, false, &own, &own, &live));
        assert!(!switches_to_live_call(true, true, &own, &own, &live), "somebody answered: the call stays");
        assert!(!switches_to_live_call(false, false, &own, &own, &live), "a member who joined rings nobody");
        assert!(!switches_to_live_call(true, false, &own, &other, &live), "a busy about another call");
        assert!(!switches_to_live_call(true, false, &own, &own, &own), "already in the live call");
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
        let from = From { voice: "v".into(), kem: vec![1, 2] };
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

    #[test]
    fn a_ring_map_names_no_node_and_a_map_with_a_dek_is_no_ring() {
        let from = From { voice: "v".into(), kem: vec![1, 2] };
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
