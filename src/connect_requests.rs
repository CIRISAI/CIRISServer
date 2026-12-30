//! **Connect requests that outlive their caller** (0.7.7, feature
//! [`FEATURE`]).
//!
//! A person's phone, December 2026: they added somebody and pressed "chat".
//! Each time the app gave up on the call (the screen was closed, or its time
//! had passed) the node dropped the work with it. Nothing was ever sent,
//! nobody was told, and no log on either side said so.
//!
//! So the work is the NODE's, not the call's:
//!
//! - one record per person ([`Record`]), written to the sealed store beside the
//!   pair rooms BEFORE any work. A repeat (a second press, an app that asks
//!   again) joins the open one;
//! - one loop per node ([`run`]) works on the open records, and goes on with
//!   them after a restart. A missing key never ends a request: it is tried
//!   again when rows land, when a peer links, when the app comes to the front,
//!   and on a timer from [`FIRST_WAIT`] growing to [`LONGEST_WAIT`];
//! - a call only WATCHES the record ([`wait`]) and answers with what it reads.
//!
//! The same loop has a second, smaller job ([`Kind::Rows`], [`send_rows_to`]):
//! after `POST /v1/contacts` this person's own rows for the contact go to them,
//! sealed, once a key of theirs READS here. The add used to do that itself, and
//! stopped as soon as a node had OFFERED the contact's rows: offered is not
//! here. That job is never listed.
//!
//! What a try does in the rooms (the pair room, the other's keys, the sealed
//! invitation) is [`crate::rooms`]'s, `src/rooms/connect.rs`.
//!
//! # Whose pen, after the session
//!
//! The person asked for the request in their own session, and it goes on after
//! that session ends. The pen the route opened is kept, in memory only, for
//! as long as the request is open, so a try costs no further use of the key
//! store. After a restart it is opened once by the node's owner binding, the
//! same door and the same authority as the room mail loop's
//! ([`crate::room_mail::PenSource`]): the live binding of this node to its
//! owner is the standing statement that this machine acts for them. The pen
//! must speak for the person who made the request, or the request waits.
//! While another device of the person has asked to remove this one, a try
//! nobody pressed for signs nothing (`RoomsHost::quiet_now`).
//!
//! # Both directions
//!
//! `out`: the requests made here. `in`: what became of the invitations that
//! arrived ([`Arrival`]). An `in` entry is answered to the owner's session on
//! this node and is never sent: to a sender, a block looks like `delivered`.
//!
//! # The log
//!
//! Either side's log alone tells the story: one line per change of stage
//! ([`line`]), with the request's id, which the sealed invitation carries. The
//! lines of this target are never collapsed ([`crate::log_dedup`]): each is
//! bounded by its producer.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use tokio::sync::{watch, Notify, Semaphore};
use tokio::time::Instant;

use crate::auth::refusal::{refuse, refuse_detail};
use crate::contacts_chat::{require_owner, ChatState, Owner};
use crate::node_lifecycle::Phase;
use crate::rooms::{
    EnvelopeState, InviterProof, PairState, Refusal, RoomView, RoomsHost, Theirs, Writer, INVITE_TTL_S, PROPOSAL_TTL_MS,
};

/// The word in `features` of `GET /v1/federation/conformance`: this node keeps
/// connect requests, answers `connect_request: true` and serves the routes
/// here.
pub const FEATURE: &str = "contacts:connect-request";

/// The header an app names its request with: eight of `a-z0-9`. It is for the
/// log and the record only; it starts nothing.
pub const HEADER: &str = "x-ciris-request-id";

/// The target of every line here (this module's path, spelled out for the
/// lines other modules write into the same story).
pub const LOG_TARGET: &str = "ciris_server::connect_requests";

/// The wait after a first try that did not get through; it doubles.
pub const FIRST_WAIT: Duration = Duration::from_secs(30);
/// The longest wait between two tries.
pub const LONGEST_WAIT: Duration = Duration::from_secs(600);
/// The least time between two tries that ask other nodes, whatever woke them.
const LEAST_BETWEEN_ASKS: Duration = Duration::from_secs(10);
/// How many tries may ask other nodes at the same time.
const ASKING_AT_ONCE: usize = 2;
/// How often the linked nodes are compared, while a request looks for keys (a
/// read of memory).
const LINK_LOOK: Duration = Duration::from_secs(5);
/// Rows that arrive together are looked at once.
const ROWS_SETTLE: Duration = Duration::from_secs(1);
/// The least time between two looks at this node's own store because rows
/// arrived. A look that took long is followed by a longer rest
/// ([`rest_after_look`]): the store is then busy taking those rows.
const LEAST_BETWEEN_LOOKS: Duration = Duration::from_secs(5);
/// How long a first try waits for the proof of the other person's invitation,
/// before it begins a room of its own.
const PROOF_WAIT: Duration = Duration::from_secs(8);
/// The least time between two rounds of asking for them.
const LEAST_BETWEEN_PROOFS: Duration = Duration::from_secs(60);
/// Before the kept requests are read again, when the store did not open.
const LOAD_AGAIN: Duration = Duration::from_secs(30);
/// A press on a request whose invitation already left sends it again only when
/// it left at least this long ago (an app that asks every few seconds is not a
/// person pressing again).
const PRESS_SENDS_AGAIN_MS: u64 = 30_000;
/// How long `POST /v1/chat` with `connect_request` waits for the room.
pub const ROOM_WAIT: Duration = Duration::from_secs(20);
/// How long `POST /v1/chat` without it waits for the invitation, in all: the
/// app up to 0.7.0 gives up at 30 s and then shows nothing.
pub const INVITE_WAIT: Duration = Duration::from_secs(25);
/// Of that, how long it goes on waiting for the invitation once the room is
/// known (CIRISServer#1094): a slow or missing contact never holds the chat
/// back, and the work goes on after the answer.
pub const INVITE_WAIT_WITH_A_ROOM: Duration = Duration::from_secs(10);

// ─── The words ──────────────────────────────────────────────────────────────

/// Why a request stands where it stands. The ids are the app's localization
/// keys; the sentences are [`REASONS`].
pub mod reason {
    /// Looking, nothing answered yet.
    pub const LOOKING: &str = "connect.looking";
    /// No node to ask.
    pub const NOBODY_TO_ASK: &str = "connect.nobody_to_ask";
    /// Nodes answered; none holds a key an invitation can be sealed to.
    pub const KEY_NOT_FOUND: &str = "connect.key_not_found";
    /// A node offered the rows and they are not readable here.
    pub const ROWS_NOT_KEPT: &str = "connect.rows_not_kept";
    /// Nobody asked has answered.
    pub const NO_ANSWER: &str = "connect.no_answer";
    /// No mesh runs, or its mailbox did not take the envelope.
    pub const NOT_CONNECTED: &str = "connect.not_connected";
    /// The invitation waits for a way to the other person.
    pub const NO_ROUTE_YET: &str = "connect.no_route_yet";
    /// The receiving node took enough mail from this one for now.
    pub const BUSY_THERE: &str = "connect.busy_there";
    /// This node's own part failed (its store, its room keys).
    pub const DEVICE_NOT_READY: &str = "connect.device_not_ready";
    /// The person's key does not open here.
    pub const CANNOT_SIGN: &str = "connect.cannot_sign";
    /// A request to remove this device is open: it signs nothing by itself.
    pub const DEVICE_ON_HOLD: &str = "connect.device_on_hold";
    /// This device joined the person's others and has not heard from one of
    /// them yet which chats there are (0.7.8).
    pub const GETTING_CHATS: &str = "connect.getting_chats";
    /// Somebody in the chat with this person is not known here yet: no other
    /// chat is opened until they are (0.7.8).
    pub const SOMEONE_UNPROVEN: &str = "connect.someone_unproven";
    /// Stopped: the person cancelled it.
    pub const CANCELLED: &str = "connect.cancelled";
    /// Stopped: the contact was removed.
    pub const CONTACT_REMOVED: &str = "connect.contact_removed";
    /// Stopped: the person was blocked here.
    pub const BLOCKED: &str = "connect.blocked";
    /// Stopped: the id names nobody.
    pub const ID_UNREADABLE: &str = "connect.id_unreadable";
    /// In, not shown: the sender is blocked here.
    pub const IN_BLOCKED: &str = "connect.in_blocked";
    /// In, not shown: their contact request was ignored here.
    pub const IN_IGNORED: &str = "connect.in_ignored";
    /// In, not shown: declined before in this room.
    pub const IN_DECLINED_BEFORE: &str = "connect.in_declined_before";
    /// In, not shown: answered already, or the person is in the room.
    pub const IN_ANSWERED_BEFORE: &str = "connect.in_answered_before";
    /// In, waiting: whether the sender is blocked rests on rows not held.
    pub const IN_WAITS_ON_DETAILS: &str = "connect.in_waits_on_details";
    /// In, not shown: it does not read.
    pub const IN_NOT_READABLE: &str = "connect.in_not_readable";
    /// In, not shown: its proposal names another person.
    pub const IN_FOR_SOMEONE_ELSE: &str = "connect.in_for_someone_else";
    /// In, not kept: more wait here than are kept (0.7.12).
    pub const IN_TOO_MANY: &str = "connect.in_too_many";
    /// In, not shown: this node's store did not take it.
    pub const IN_NOT_SAVED: &str = "connect.in_not_saved";
}

/// Every reason id with its English, for the app and for the log.
pub const REASONS: &[(&str, &str)] = &[
    ("connect.looking", "Looking for this person's devices."),
    ("connect.nobody_to_ask", "This device isn't connected to anyone who could help find this person. It tries again by itself."),
    ("connect.key_not_found", "This person's devices haven't been found yet. This device keeps looking."),
    ("connect.rows_not_kept", "This person was found, but their details haven't reached this device yet. It keeps trying."),
    ("connect.no_answer", "Nobody who could help find this person has answered yet. This device tries again by itself."),
    ("connect.not_connected", "This device isn't connected right now. The request goes out when it is."),
    ("connect.no_route_yet", "There is no way to reach this person's device yet. This device keeps trying."),
    ("connect.busy_there", "The other side is busy. This device tries again in a minute."),
    ("connect.device_not_ready", "This device couldn't do its part yet. It tries again by itself."),
    ("connect.cannot_sign", "This device can't sign for you right now. The request goes on when it can."),
    ("connect.device_on_hold", "One of your devices asked to remove this one. Until you answer that, this device sends nothing by itself."),
    ("connect.getting_chats", "This device is still getting your chats from your other device."),
    ("connect.someone_unproven", "This device is still checking who is in your chat with this person. Until then, it won't open another one."),
    ("connect.cancelled", "You cancelled this request."),
    ("connect.contact_removed", "You removed this person from your contacts, so the request stopped."),
    ("connect.blocked", "You blocked this person, so no request goes to them. Unblock them first."),
    ("connect.id_unreadable", "This person's ID can't be read, so the request can't be sent."),
    ("connect.in_blocked", "You blocked this person, so their request isn't shown."),
    ("connect.in_ignored", "You ignored this person's contact request, so it isn't shown."),
    ("connect.in_declined_before", "You said no to this person's invitation before, so it isn't shown again."),
    ("connect.in_answered_before", "You already answered this invitation."),
    ("connect.in_waits_on_details", "This device is waiting for more details about this person before you can answer."),
    ("connect.in_not_readable", "An invitation arrived that this device couldn't read."),
    ("connect.in_for_someone_else", "An invitation arrived that was made for someone else."),
    ("connect.in_too_many", "Too many invitations are waiting here. New ones from people you don't know aren't kept for now."),
    ("connect.in_not_saved", "An invitation arrived, but this device couldn't save it."),
];

/// The English of a reason id; the id itself for one not in [`REASONS`].
#[must_use]
pub fn words(id: &str) -> &str {
    REASONS.iter().find(|(i, _)| *i == id).map_or(id, |(_, t)| *t)
}

/// Where a request stands. The words are the contract with the app.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// Out: the room is not there yet.
    Preparing,
    /// Out: no key of the other person's is held to seal an invitation to.
    FindingKeys,
    /// Out: the invitation was handed to the mesh; nobody took it yet.
    Sending,
    /// Out: a mail node took it for them (it holds it, or passed it on).
    HeldForThem,
    /// Out: a node of theirs took it.
    Delivered,
    /// Out: they said yes (or this person accepted theirs).
    Accepted,
    /// Out: they said no.
    Declined,
    /// Out: it is not tried again by itself.
    Stopped,
    /// In: it arrived and is in the list of invitations.
    Arrived,
    /// In: it arrived and cannot be answered yet.
    Waiting,
    /// In: it arrived and is not shown.
    NotShown,
}

impl Stage {
    /// The word on the wire and in the log.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Preparing => "preparing",
            Self::FindingKeys => "finding_keys",
            Self::Sending => "sending",
            Self::HeldForThem => "held_for_them",
            Self::Delivered => "delivered",
            Self::Accepted => "accepted",
            Self::Declined => "declined",
            Self::Stopped => "stopped",
            Self::Arrived => "arrived",
            Self::Waiting => "waiting",
            Self::NotShown => "not_shown",
        }
    }

    /// Whether nothing more is done for an outgoing request.
    #[must_use]
    pub fn over(self) -> bool {
        matches!(self, Self::Accepted | Self::Declined | Self::Stopped)
    }
}

/// Which node was asked about the other person.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Who {
    /// A serve node (it carries mail and holds announced people's rows).
    ServeNode,
    /// A node of the person asked for.
    TheirDevice,
    /// Another node this one is linked to. It is asked too and named in the
    /// log; the app is told of the two kinds above only.
    Other,
}

/// What a record is for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// A request to connect: a room of two and an invitation. The app sees it.
    #[default]
    Connect,
    /// This person's own rows for a contact just added, on their way to them.
    /// In the log only.
    Rows,
}

/// What a node asked about a person came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Answer {
    /// No link to it, so it was not asked.
    NotAsked,
    /// Asked; nothing came back.
    NoAnswer,
    /// No way to it is known.
    NoRoute,
    /// It answered, and nothing it holds carries an invite key of theirs.
    NoKey,
    /// It offered the person's rows, and they do not read here.
    RowsNotKept,
}

impl Answer {
    fn as_str(self) -> &'static str {
        match self {
            Self::NotAsked => "not_asked",
            Self::NoAnswer => "no_answer",
            Self::NoRoute => "no_route",
            Self::NoKey => "no_key",
            Self::RowsNotKept => "rows_not_kept",
        }
    }

    fn words(self) -> &'static str {
        match self {
            Self::NotAsked => "not asked (no link)",
            Self::NoAnswer => "no answer",
            Self::NoRoute => "no route",
            Self::NoKey => "no invite key there",
            Self::RowsNotKept => "rows not kept",
        }
    }
}

/// One node's answer, as a request waits on it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeAnswer {
    /// The node (whole here; six characters in every answer and line).
    pub node: String,
    /// What it is to the request.
    pub who: Who,
    /// What it answered.
    pub answer: Answer,
    /// For [`Answer::RowsNotKept`]: why they do not read, a token:
    /// `not_landed_yet` where they, or rows they rest on, are not here;
    /// otherwise persist's refusal to read what is (`undecided`,
    /// `unreadable_row`, `store_error`).
    #[serde(default)]
    pub reason: Option<String>,
    /// Rows it offered that were not held then.
    #[serde(default)]
    pub offered: u32,
    /// Rows it named that were held already.
    #[serde(default)]
    pub already_held: u32,
}

/// The first six characters of a key's thumbprint: what a log line and an
/// answer name a person or a node by.
#[must_use]
pub fn short(id: &str) -> String {
    let tail = match id.rsplit_once(':') {
        Some((_, t)) => t,
        // A name with no thumbprint form ends in its own fingerprint.
        None => id.rsplit('-').next().unwrap_or(id),
    };
    tail.chars().take(6).collect()
}

/// The request id in `raw`, when it has the agreed shape.
#[must_use]
pub fn read_id(raw: &str) -> Option<String> {
    let raw = raw.trim();
    (raw.len() == 8 && raw.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())).then(|| raw.to_owned())
}

/// A fresh request id.
#[must_use]
pub fn new_id() -> String {
    const LETTERS: &[u8; 36] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut b = [0u8; 8];
    if ciris_crypto::random::fill(&mut b).is_err() {
        // It only has to tell requests apart in a log: the clock does.
        b = now_ms().to_le_bytes();
    }
    b.iter().map(|x| char::from(LETTERS[usize::from(*x) % LETTERS.len()])).collect()
}

/// The id this HTTP request goes by: the app's ([`HEADER`]), or one made here.
#[must_use]
pub fn id_of(headers: &HeaderMap) -> String {
    headers.get(HEADER).and_then(|v| v.to_str().ok()).and_then(read_id).unwrap_or_else(new_id)
}

/// A stable id for something that arrived without one: the same text gives
/// the same id at every read.
#[must_use]
pub(crate) fn id_from(text: &str) -> String {
    use sha2::Digest as _;
    const LETTERS: &[u8; 36] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    sha2::Sha256::digest(text.as_bytes())
        .iter()
        .take(8)
        .map(|x| char::from(LETTERS[usize::from(*x) % LETTERS.len()]))
        .collect()
}

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0)
}

fn rfc3339(ms: u64) -> String {
    chrono::DateTime::from_timestamp_millis(i64::try_from(ms).unwrap_or(0))
        .unwrap_or_default()
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

// ─── What is kept ───────────────────────────────────────────────────────────

/// One request to connect with one person: the last one made for them. Kept in
/// the sealed store of this node.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// What it is for.
    #[serde(default)]
    pub kind: Kind,
    /// The id it goes by in the log and in the sealed invitation.
    pub request_id: String,
    /// Who asked (this node's owner).
    pub owner: String,
    /// The person asked for.
    pub key_id: String,
    /// Where it stands.
    pub stage: Stage,
    /// Why, an id of [`REASONS`].
    #[serde(default)]
    pub reason: Option<String>,
    /// When it came to this stage.
    pub since_ms: u64,
    /// When it was made.
    pub started_at_ms: u64,
    /// When it is tried again by itself.
    #[serde(default)]
    pub next_try_at_ms: Option<u64>,
    /// Tries so far.
    #[serde(default)]
    pub tries: u32,
    /// The room of two.
    #[serde(default)]
    pub community_id: Option<String>,
    /// What each node asked answered, at the last try.
    #[serde(default)]
    pub waits_on: Vec<NodeAnswer>,
    /// The signed proposal the invitation carries (row id, hex): a later send
    /// carries the same one while it stands.
    #[serde(default)]
    pub proposal: Option<String>,
    /// The envelopes it left in, one per device key.
    #[serde(default)]
    pub envelopes: Vec<String>,
    /// When they left.
    #[serde(default)]
    pub sent_at_ms: Option<u64>,
    /// Signed rows a caller gave to introduce the person's devices (hex), not
    /// yet put through the door.
    #[serde(default)]
    pub introduction: Vec<String>,
    /// [`Kind::Rows`]: this node holds rows of this person's to send. Without
    /// (a device that joined by a code) the job ends when the contact's key is
    /// here: the person's other device sends them.
    #[serde(default)]
    pub own_rows: bool,
}

/// (owner, person, what for).
type Key = (String, String, Kind);

impl Record {
    fn new(kind: Kind, ask: &Ask) -> Self {
        let now = now_ms();
        Self {
            kind,
            request_id: ask.request_id.clone(),
            owner: ask.owner.clone(),
            key_id: ask.person.clone(),
            // The rows need no room.
            stage: if kind == Kind::Rows { Stage::FindingKeys } else { Stage::Preparing },
            reason: None,
            since_ms: now,
            started_at_ms: now,
            next_try_at_ms: None,
            tries: 0,
            community_id: None,
            waits_on: Vec::new(),
            proposal: None,
            envelopes: Vec::new(),
            sent_at_ms: None,
            introduction: ask.introduction.clone(),
            own_rows: kind == Kind::Rows && ask.pen.is_some(),
        }
    }

    fn key(&self) -> Key {
        (self.owner.clone(), self.key_id.clone(), self.kind)
    }

    /// Whether `other` is this same request, and not one made later (or before)
    /// for the same person.
    fn is(&self, other: &Self) -> bool {
        self.request_id == other.request_id && self.started_at_ms == other.started_at_ms
    }

    /// What its lines begin with.
    fn label(&self) -> String {
        match self.kind {
            Kind::Connect => format!("connect request {}", self.request_id),
            Kind::Rows => format!("contact rows {}", self.request_id),
        }
    }

    /// The entry the app reads (`direction: out`).
    #[must_use]
    pub fn json(&self) -> serde_json::Value {
        entry(
            &self.request_id,
            &self.key_id,
            "out",
            self.stage,
            self.reason.as_deref(),
            self.since_ms,
            self.started_at_ms,
            self.next_try_at_ms,
            self.tries,
            self.community_id.as_deref(),
            &self.waits_on,
        )
    }

    /// Whether a change from `before` is worth a line: the stage, the reason,
    /// or what the nodes answered.
    fn says_something_new(&self, before: &Self) -> bool {
        self.stage != before.stage || self.reason != before.reason || answers_text(&self.waits_on) != answers_text(&before.waits_on)
    }
}

/// What became of an invitation that arrived: the last one of each room of two.
/// Kept on this node and answered to its owner's session; never sent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Arrival {
    /// The sender's request id, carried in the sealed invitation (one made
    /// here for a sender that carries none).
    pub request_id: String,
    /// Whom it is for.
    pub owner: String,
    /// The person it says it is from; see `proven`.
    pub key_id: String,
    /// The room it invites to.
    pub room: String,
    /// Its signed proposal (row id, hex): the same one again is the same
    /// invitation.
    pub proposal: String,
    /// `arrived`, `waiting` or `not_shown`.
    pub stage: Stage,
    /// Why, an id of [`REASONS`].
    #[serde(default)]
    pub reason: Option<String>,
    /// When it came to this stage.
    pub since_ms: u64,
    /// When it arrived.
    pub started_at_ms: u64,
    /// Whether it is proven to be from `key_id`
    /// (`RoomsHost::inviter_proven`); `None`: not known.
    #[serde(default)]
    pub proven: Option<bool>,
}

impl Arrival {
    /// The entry the app reads (`direction: in`): that of a request, and
    /// `inviter_proven`, as in the list of invitations.
    #[must_use]
    pub fn json(&self) -> serde_json::Value {
        let mut e = entry(
            &self.request_id,
            &self.key_id,
            "in",
            self.stage,
            self.reason.as_deref(),
            self.since_ms,
            self.started_at_ms,
            None,
            0,
            Some(self.room.as_str()).filter(|r| !r.is_empty()),
            &[],
        );
        if let Some(o) = e.as_object_mut() {
            o.insert("inviter_proven".into(), serde_json::json!(self.proven));
        }
        e
    }
}

#[allow(clippy::too_many_arguments)] // the one place that spells the entry
fn entry(
    request_id: &str,
    key_id: &str,
    direction: &str,
    stage: Stage,
    reason: Option<&str>,
    since_ms: u64,
    started_at_ms: u64,
    next_try_at_ms: Option<u64>,
    tries: u32,
    community_id: Option<&str>,
    waits_on: &[NodeAnswer],
) -> serde_json::Value {
    let waits: Vec<serde_json::Value> = waits_on
        .iter()
        .filter(|a| a.who != Who::Other)
        .map(|a| {
            let mut m = serde_json::json!({
                "who": if a.who == Who::ServeNode { "serve_node" } else { "their_device" },
                "id": short(&a.node),
                "answer": a.answer.as_str(),
            });
            if let (Answer::RowsNotKept, Some(o)) = (a.answer, m.as_object_mut()) {
                o.insert("reason".into(), serde_json::json!(a.reason));
            }
            m
        })
        .collect();
    serde_json::json!({
        "request_id": request_id,
        "key_id": key_id,
        "direction": direction,
        "stage": stage.as_str(),
        "reason_id": reason,
        "since": rfc3339(since_ms),
        "started_at": rfc3339(started_at_ms),
        "next_try_at": next_try_at_ms.map(rfc3339),
        "tries": tries,
        "community_id": community_id,
        "waits_on": waits,
    })
}

// ─── The log ────────────────────────────────────────────────────────────────

/// `; serve nodes a, b: rows not kept (not_landed_yet); their device c: no
/// route`: who answered what, the same answers together.
fn answers_text(answers: &[NodeAnswer]) -> String {
    let mut by: BTreeMap<(Who, String), Vec<String>> = BTreeMap::new();
    for a in answers {
        let said = match (&a.reason, a.answer) {
            (Some(r), Answer::RowsNotKept) => format!("{} ({r})", a.answer.words()),
            _ => a.answer.words().to_owned(),
        };
        by.entry((a.who, said)).or_default().push(short(&a.node));
    }
    let mut out = String::new();
    for ((who, said), nodes) in by {
        let many = nodes.len() > 1;
        let label = match who {
            Who::ServeNode if many => "serve nodes",
            Who::ServeNode => "serve node",
            Who::TheirDevice if many => "their devices",
            Who::TheirDevice => "their device",
            Who::Other if many => "other linked nodes",
            Who::Other => "another linked node",
        };
        out.push_str(&format!("; {label} {}: {said}", nodes.join(", ")));
    }
    out
}

/// The one line a change of stage leaves, at `at_ms`:
/// `connect request ab12cd34 to BobKey: finding_keys, 42 s; <why>; serve nodes
/// SrvOne, Srv-Tw: rows not kept (not_landed_yet); their device BobDev: no
/// route; next try in 30 s`.
fn line(r: &Record, at_ms: u64) -> String {
    let mut s = format!(
        "{} to {}: {}, {} s",
        r.label(),
        short(&r.key_id),
        // Rows that went, or need not go, are done; nobody stopped them.
        if r.kind == Kind::Rows && r.stage == Stage::Stopped && r.reason.is_none() { "done" } else { r.stage.as_str() },
        at_ms.saturating_sub(r.started_at_ms) / 1000
    );
    if let Some(id) = r.reason.as_deref() {
        s.push_str(&format!("; {} ({id})", words(id).trim_end_matches('.')));
    }
    s.push_str(&answers_text(&r.waits_on));
    if let Some(at) = r.next_try_at_ms {
        s.push_str(&format!("; next try in {} s", at.saturating_sub(at_ms) / 1000));
    }
    s
}

/// A line of the receiving side.
pub(crate) fn say_in(id: &str, from: &str, what: &str) {
    tracing::info!("connect request {id} from {}: {what}", if from.is_empty() { "nobody named".to_owned() } else { short(from) });
}

/// A line about the outgoing request `id`.
pub(crate) fn say_out(id: &str, person: &str, what: &str) {
    tracing::info!("connect request {id} to {}: {what}", short(person));
}

// ─── The board: every request of this node, in memory ───────────────────────

/// A request as its watchers see it.
#[derive(Clone, Debug)]
pub struct Progress {
    /// The record.
    pub rec: Record,
    /// Tries that ended in this process, whatever came of them.
    pub tries_ended: u32,
    /// What the last try was refused with; `None` once one got through.
    pub refusal: Option<Refusal>,
    /// This person accepted the other's own invitation: the answer's envelope.
    pub reply: Option<String>,
    /// The room's name as that invitation stated it.
    pub name: Option<String>,
    /// The room was founded for this request, by this process.
    pub founded: bool,
}

/// One request in memory.
struct Live {
    tell: watch::Sender<Progress>,
    pen: Option<Writer>,
    /// When it is tried next; `None`: nothing is due.
    due: Option<Instant>,
    /// When this node's own store is looked at for a key that arrived.
    look_due: Option<Instant>,
    /// No such look before this.
    look_from: Instant,
    /// No try that asks other nodes before this.
    ask_from: Instant,
    /// The wait before the next try.
    wait: Duration,
    /// A try is running.
    trying: bool,
    /// What runs only looks at this node's own store.
    only_look: bool,
    /// Something new came while it ran: try again at once.
    again: bool,
    /// The person pressed since the last try ended.
    pressed: bool,
    /// An invitation of the person asked for waits for its proof: the wait
    /// before the rows that prove it are asked for again.
    proof: Option<Duration>,
}

impl Live {
    fn new(rec: Record, pen: Option<Writer>, pressed: bool) -> Self {
        let now = Instant::now();
        let over = rec.stage.over();
        Self {
            tell: watch::Sender::new(Progress { rec, tries_ended: 0, refusal: None, reply: None, name: None, founded: false }),
            pen,
            due: (!over).then_some(now),
            look_due: None,
            look_from: now,
            ask_from: now,
            wait: Duration::ZERO,
            trying: false,
            only_look: false,
            again: false,
            pressed,
            proof: None,
        }
    }

    /// Whether rows that land may bring what it waits for: a key, or a proof.
    fn wants_rows(&self) -> bool {
        self.stage() == Stage::FindingKeys || self.proof.is_some()
    }

    fn stage(&self) -> Stage {
        self.tell.borrow().rec.stage
    }
}

/// Every request this node keeps, and what its loop needs.
pub struct Board {
    live: Mutex<HashMap<Key, Live>>,
    /// The kept records were read.
    loaded: tokio::sync::OnceCell<()>,
    /// One start, press or stop at a time, so two calls never make two records
    /// for one person.
    starting: tokio::sync::Mutex<()>,
    /// One write of a record at a time, and always of what is newest.
    keeping: tokio::sync::Mutex<()>,
    /// One room is prepared at a time.
    preparing: tokio::sync::Mutex<()>,
    /// The tries that may ask other nodes.
    asking: Semaphore,
    /// Something changed for the loop.
    wake: Notify,
    /// The loop runs.
    running: AtomicBool,
    /// Where the owner's seed is, for the pen after a restart.
    seed_dir: Mutex<Option<PathBuf>>,
    /// The last answer of each node asked about each person, and when.
    pub(crate) answers: Mutex<HashMap<(String, String), (NodeAnswer, std::time::Instant)>>,
    /// (person, node) to when that node was last asked about them, and whether
    /// it then named rows.
    pub(crate) asks: Mutex<HashMap<(String, String), (std::time::Instant, bool)>>,
    /// The last reading of who each held invitation is from, for the lists.
    pub(crate) proofs: Mutex<HashMap<String, (std::time::Instant, InviterProof)>>,
    /// Whether a room of one holds a message, and when that was read.
    pub(crate) words_in: Mutex<HashMap<String, (std::time::Instant, bool)>>,
}

impl Default for Board {
    fn default() -> Self {
        Self {
            live: Mutex::default(),
            loaded: tokio::sync::OnceCell::new(),
            starting: tokio::sync::Mutex::new(()),
            keeping: tokio::sync::Mutex::new(()),
            preparing: tokio::sync::Mutex::new(()),
            asking: Semaphore::new(ASKING_AT_ONCE),
            wake: Notify::new(),
            running: AtomicBool::new(false),
            seed_dir: Mutex::default(),
            answers: Mutex::default(),
            asks: Mutex::default(),
            proofs: Mutex::default(),
            words_in: Mutex::default(),
        }
    }
}

/// A poisoned lock still holds its value: a panic elsewhere must not lose a
/// person's request.
pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What the loop has to listen for.
struct Need {
    /// A request waits for rows: a key, or a proof.
    finding: bool,
    /// An invitation is on its way.
    sending: bool,
    /// The next thing due.
    next: Option<Instant>,
}

impl Board {
    fn record(&self, key: &Key) -> Option<Record> {
        lock(&self.live).get(key).map(|l| l.tell.borrow().rec.clone())
    }

    /// Every request of `owner`, the newest first.
    fn records(&self, owner: &str) -> Vec<Record> {
        let mut out: Vec<Record> = lock(&self.live)
            .iter()
            .filter(|(k, _)| k.0 == owner && k.2 == Kind::Connect)
            .map(|(_, l)| l.tell.borrow().rec.clone())
            .collect();
        out.sort_by(|a, b| (b.started_at_ms, &b.request_id).cmp(&(a.started_at_ms, &a.request_id)));
        out
    }

    fn find(&self, owner: &str, request_id: &str) -> Option<Key> {
        lock(&self.live)
            .iter()
            .find(|(k, l)| k.0 == owner && k.2 == Kind::Connect && l.tell.borrow().rec.request_id == request_id)
            .map(|(k, _)| k.clone())
    }

    /// Whether a request works on `room`, `owner`'s room of two with `other`: it
    /// is open, or its person said yes and their seat may still be on its way.
    /// One that has not come to its room yet works on the one remembered for
    /// the two: that is the room it will use.
    fn works_on(&self, owner: &str, other: Option<&str>, room: &str) -> bool {
        let life = u64::from(INVITE_TTL_S) * 1000;
        lock(&self.live).iter().any(|(k, l)| {
            let p = l.tell.borrow();
            let its_room = match p.rec.community_id.as_deref() {
                Some(r) => r == room,
                None => k.2 == Kind::Connect && k.0 == owner && other == Some(k.1.as_str()),
            };
            its_room
                && (!p.rec.stage.over()
                    || (p.rec.stage == Stage::Accepted && now_ms().saturating_sub(p.rec.since_ms) < life))
        })
    }

    /// The open request whose room is `room`.
    fn of_room(&self, room: &str) -> Option<Key> {
        lock(&self.live)
            .iter()
            .find(|(_, l)| {
                let p = l.tell.borrow();
                p.rec.community_id.as_deref() == Some(room) && !p.rec.stage.over()
            })
            .map(|(k, _)| k.clone())
    }

    /// Mark every request that is due as running and answer them: (key,
    /// whether it is only a look at this node's own store).
    fn take_due(&self, now: Instant) -> Vec<(Key, bool)> {
        let mut out = Vec::new();
        for (k, l) in lock(&self.live).iter_mut() {
            if l.trying || l.stage().over() {
                continue;
            }
            if l.due.is_some_and(|d| d <= now) {
                (l.due, l.look_due, l.trying, l.only_look) = (None, None, true, false);
                out.push((k.clone(), false));
            } else if l.look_due.is_some_and(|d| d <= now) {
                (l.look_due, l.trying, l.only_look) = (None, true, true);
                out.push((k.clone(), true));
            }
        }
        out
    }

    /// A try ended.
    fn ended(&self, key: &Key) {
        if let Some(l) = lock(&self.live).get_mut(key) {
            l.trying = false;
            if std::mem::take(&mut l.again) && !l.stage().over() {
                l.due = Some(Instant::now());
            } else if !l.only_look {
                // The try that ended was theirs who pressed while it ran; the
                // next one, minutes later, is nobody's.
                l.pressed = false;
            }
        }
    }

    /// Try `key` now, or again as soon as the try that runs has ended.
    fn due_now(&self, key: &Key) {
        if let Some(l) = lock(&self.live).get_mut(key) {
            if l.trying {
                l.again = true;
            } else if !l.stage().over() {
                l.due = Some(Instant::now());
            }
        }
        self.wake.notify_one();
    }

    /// Try `key` at `at` at the latest.
    fn due_by(&self, key: &Key, at: Instant) {
        if let Some(l) = lock(&self.live).get_mut(key) {
            l.due = Some(l.due.map_or(at, |d| d.min(at)));
        }
    }

    /// The app is in front again: everything open is due.
    fn all_due(&self) {
        let now = Instant::now();
        for l in lock(&self.live).values_mut() {
            if !l.trying && !l.stage().over() {
                l.due = Some(now.max(l.ask_from));
            }
        }
    }

    /// These nodes linked: whoever looks for keys asks them, within the minute
    /// too, unless they had named rows (edge would answer in their place).
    fn nodes_linked(&self, new: &BTreeSet<String>) {
        lock(&self.asks).retain(|(_, node), (_, had_rows)| *had_rows || !new.contains(node));
        let now = Instant::now();
        for l in lock(&self.live).values_mut() {
            if !l.trying && l.stage() == Stage::FindingKeys {
                let at = now.max(l.ask_from);
                l.due = Some(l.due.map_or(at, |d| d.min(at)));
            }
        }
    }

    /// Rows landed: whoever looks for keys, or for a proof, looks here.
    fn rows_landed(&self) {
        let now = Instant::now();
        for l in lock(&self.live).values_mut() {
            if !l.trying && !l.stage().over() && l.wants_rows() && l.look_due.is_none() {
                l.look_due = Some(now.max(l.look_from));
            }
        }
    }

    fn need(&self) -> Need {
        let mut n = Need { finding: false, sending: false, next: None };
        for l in lock(&self.live).values() {
            let stage = l.stage();
            if stage.over() {
                continue;
            }
            n.finding |= l.wants_rows();
            n.sending |= matches!(stage, Stage::Sending | Stage::HeldForThem);
            if !l.trying {
                for d in [l.due, l.look_due].into_iter().flatten() {
                    n.next = Some(n.next.map_or(d, |x| x.min(d)));
                }
            }
        }
        n
    }

    /// The last answer of each node asked about `person`.
    pub(crate) fn answers_about(&self, person: &str) -> Vec<NodeAnswer> {
        lock(&self.answers).iter().filter(|((p, _), _)| p == person).map(|(_, (a, _))| a.clone()).collect()
    }
}

/// How long the store is left alone after a look at it took `took`.
fn rest_after_look(took: Duration) -> Duration {
    LEAST_BETWEEN_LOOKS.max(took * 4)
}

/// The wait after a try that did not get through, given the wait before it.
fn next_wait(last: Duration) -> Duration {
    if last.is_zero() {
        FIRST_WAIT
    } else {
        (last * 2).min(LONGEST_WAIT)
    }
}

// ─── Changing a record ──────────────────────────────────────────────────────

/// Change the request `key`: in memory, for its watchers, in the log, and in
/// the sealed store, in that order. A request that is over is never changed
/// (a cancel stands against the try that was still running). Answers the
/// record as it is then.
async fn change(host: &RoomsHost, key: &Key, f: impl FnOnce(&mut Progress)) -> Option<Record> {
    let rec = {
        let mut live = lock(&host.connect.live);
        let l = live.get_mut(key)?;
        let before = l.tell.borrow().clone();
        if before.rec.stage.over() {
            return Some(before.rec);
        }
        let mut after = before.clone();
        f(&mut after);
        if after.rec.stage != before.rec.stage {
            after.rec.since_ms = now_ms();
        }
        if after.rec.stage.over() {
            after.rec.next_try_at_ms = None;
            after.rec.introduction.clear();
            l.pen = None;
            l.due = None;
            l.look_due = None;
        }
        if after.rec.says_something_new(&before.rec) {
            tracing::info!("{}", line(&after.rec, now_ms()));
        }
        let changed = after.rec != before.rec;
        let rec = after.rec.clone();
        l.tell.send_replace(after);
        if !changed {
            return Some(rec);
        }
        // The room list says which chat a request works on.
        crate::shared_read::changed();
        rec
    };
    keep(host, key).await;
    Some(rec)
}

/// Write the newest state of `key` to the sealed store.
async fn keep(host: &RoomsHost, key: &Key) {
    let _one = host.connect.keeping.lock().await;
    let Some(rec) = host.connect.record(key) else { return };
    // Nobody reads back what became of a contact's rows but the log.
    let kept = if rec.kind == Kind::Rows && rec.stage.over() { host.forget_connect(&rec).await } else { host.keep_connect(&rec).await };
    if let Err(r) = kept {
        tracing::warn!("{}: it is not kept in the sealed store ({r}); a restart goes on from an earlier state", rec.label());
    }
}

/// Read the kept requests once.
async fn load(host: &RoomsHost) -> Result<(), Refusal> {
    host.connect
        .loaded
        .get_or_try_init(|| async {
            let kept = host.kept_connects().await?;
            let mut live = lock(&host.connect.live);
            for rec in kept {
                if !rec.stage.over() {
                    tracing::info!("{}; it goes on after a restart", line(&rec, now_ms()));
                }
                live.entry(rec.key()).or_insert_with(|| Live::new(rec, None, false));
            }
            Ok::<(), Refusal>(())
        })
        .await
        .map(|_| ())
}

/// Whether a request of `owner`'s works on `room`, their room of two with
/// `other` ([`Board::works_on`]), those kept from before a restart included.
/// Unread is a yes: a chat somebody works on must not be called unfinished.
pub(crate) async fn works_on(host: &RoomsHost, owner: &str, other: Option<&str>, room: &str) -> bool {
    load(host).await.is_err() || host.connect.works_on(owner, other, room)
}

// ─── Starting, joining, pressing, stopping ──────────────────────────────────

/// What a caller asks for.
#[derive(Clone)]
pub(crate) struct Ask {
    /// This node's owner.
    pub(crate) owner: String,
    /// The person to connect with.
    pub(crate) person: String,
    /// The id of the call that asked.
    pub(crate) request_id: String,
    /// Signed rows introducing the person's devices (hex, checked to be hex).
    pub(crate) introduction: Vec<String>,
    /// The pen the route opened, when it opened one.
    pub(crate) pen: Option<Writer>,
}

/// A request a caller watches.
pub(crate) struct Joined {
    /// Its state, as it changes.
    seen: watch::Receiver<Progress>,
    /// It was already open.
    pub(crate) joined: bool,
    /// The count of ended tries that means "a try since this call ended".
    want: u32,
}

/// **Start a request, or join the open one for that person.** The record is
/// written before anything else is done. Run it in a task of its own
/// ([`start_apart`]): the caller may go away at any moment.
///
/// # Errors
/// The sealed store: with no record nothing is begun.
async fn start(host: RoomsHost, ask: Ask) -> Result<Joined, Refusal> {
    let board = Arc::clone(&host.connect);
    let _one = board.starting.lock().await;
    load(&host).await?;
    let key: Key = (ask.owner.clone(), ask.person.clone(), Kind::Connect);
    if let Some(open) = board.record(&key).filter(|r| !r.stage.over()) {
        let given = !ask.introduction.is_empty();
        if given {
            // Before the next try is due, so that try reads them.
            let rows = ask.introduction.clone();
            change(&host, &key, |p| p.rec.introduction.extend(rows)).await;
        }
        let joined = {
            let mut live = lock(&board.live);
            live.get_mut(&key).map(|l| {
                let now = Instant::now();
                if ask.pen.is_some() {
                    l.pen = ask.pen.clone();
                }
                l.pressed = true;
                // A look at this node's own store is no try: one follows it.
                let running = l.trying && !l.only_look;
                if l.trying {
                    l.again |= given || l.only_look;
                } else if !l.stage().over() {
                    // With rows in hand nobody has to be asked.
                    l.due = Some(if given { now } else { now.max(l.ask_from) });
                }
                let ended = l.tell.borrow().tries_ended;
                Joined {
                    seen: l.tell.subscribe(),
                    joined: true,
                    want: ended + if running && given { 2 } else { 1 },
                }
            })
        };
        if let Some(j) = joined {
            say_out(
                &open.request_id,
                &open.key_id,
                &format!("asked for again (call {}), it is already under way: {}", ask.request_id, open.stage.as_str()),
            );
            board.wake.notify_one();
            ensure_running(&host);
            return Ok(j);
        }
    }
    // They said yes and their seat is on its way: asking again would invite
    // somebody who already came.
    if let Some(room) = board
        .record(&key)
        .filter(|r| r.stage == Stage::Accepted && now_ms().saturating_sub(r.since_ms) < u64::from(INVITE_TTL_S) * 1000)
        .and_then(|r| r.community_id)
    {
        if host.seat_on_its_way(&ask.owner, &room).await {
            let live = lock(&board.live);
            if let Some(l) = live.get(&key) {
                return Ok(Joined { seen: l.tell.subscribe(), joined: true, want: 0 });
            }
        }
    }
    let rec = Record::new(Kind::Connect, &ask);
    host.keep_connect(&rec).await?;
    let seen = begin(&host, rec, ask.pen);
    Ok(Joined { seen, joined: false, want: 1 })
}

/// Put a new record on the board, in the place of an older one of its key.
fn begin(host: &RoomsHost, rec: Record, pen: Option<Writer>) -> watch::Receiver<Progress> {
    tracing::info!("{}", line(&rec, rec.started_at_ms));
    let key = rec.key();
    let mut new = Live::new(rec, pen, true);
    let seen = new.tell.subscribe();
    {
        let mut live = lock(&host.connect.live);
        if live.get(&key).is_some_and(|l| l.trying) {
            // A try of the one before this (cancelled a moment ago) still
            // runs: one at a time for a person, so this one follows it.
            (new.trying, new.again, new.due) = (true, true, None);
        }
        live.insert(key, new);
    }
    host.connect.wake.notify_one();
    ensure_running(host);
    seen
}

/// **This person's own rows go to a contact just added** (`POST /v1/contacts`),
/// sealed, as soon as a key of the contact's reads here; until then the nodes
/// are asked for the contact's rows, on this loop's times. It outlives the call
/// and a restart, ends when the contact is removed or blocked, and is in the log
/// only. An add again sends them again.
pub(crate) async fn send_rows_to(host: &RoomsHost, ask: Ask) {
    let _one = host.connect.starting.lock().await;
    // One not read is one this record replaces.
    let _ = load(host).await;
    host.contact_rows_due(&ask.owner, &ask.person).await;
    let rec = Record::new(Kind::Rows, &ask);
    if let Err(r) = host.keep_connect(&rec).await {
        tracing::warn!("{}: it is not kept in the sealed store ({r}); a restart forgets it", rec.label());
    }
    begin(host, rec, ask.pen);
}

/// [`start`] in a task of its own, so a caller who goes away in the middle of
/// it leaves either no request or a whole one.
///
/// # Errors
/// As [`start`].
pub(crate) async fn start_apart(host: &RoomsHost, ask: Ask) -> Result<Joined, Refusal> {
    match crate::workload::spawn_carried(start(host.clone(), ask)).await {
        Ok(r) => r,
        Err(e) => Err(Refusal::new(503, "chat.store_unavailable", format!("the request was not begun: {e}"))),
    }
}

/// Watch `j` until `enough` says so or `until` is reached, and answer what is
/// read then. The caller of a route waits here; the work does not depend on it.
pub(crate) async fn wait(j: &mut Joined, until: Instant, enough: impl Fn(&Progress) -> bool) -> Progress {
    loop {
        let p = j.seen.borrow_and_update().clone();
        crate::http_log::note(format!("connect request {} at {}", p.rec.request_id, p.rec.stage.as_str()));
        if enough(&p) {
            return p;
        }
        tokio::select! {
            r = j.seen.changed() => {
                if r.is_err() {
                    return j.seen.borrow().clone();
                }
            }
            () = tokio::time::sleep_until(until) => return j.seen.borrow().clone(),
        }
    }
}

/// What `POST /v1/chat` with `connect_request` waits for: the room, or the end.
pub(crate) fn has_a_room(p: &Progress) -> bool {
    p.rec.community_id.is_some() || p.rec.stage.over()
}

/// What `POST /v1/chat` without it waits for: the invitation left, or the
/// request is over, or a try since this call ended without it.
pub(crate) fn invitation_settled(want: u32) -> impl Fn(&Progress) -> bool {
    move |p| p.rec.stage.over() || !p.rec.envelopes.is_empty() || p.tries_ended >= want
}

impl Joined {
    /// The ended-try count this caller waits for ([`invitation_settled`]).
    pub(crate) fn want(&self) -> u32 {
        self.want
    }

    /// The record as it is now.
    pub(crate) fn record(&self) -> Record {
        self.seen.borrow().rec.clone()
    }
}

/// **The request to `person` stops**: it is not tried again by itself, and an
/// envelope of it still waiting here is not sent. What a mail node or their
/// device already took is not called back (nothing on the wire says so).
/// `None`: there is no request for that person, or the store does not open.
pub(crate) async fn stop(host: &RoomsHost, owner: &str, person: &str, why: &'static str) -> Option<Record> {
    if load(host).await.is_err() {
        return None;
    }
    if matches!(why, reason::BLOCKED | reason::CONTACT_REMOVED) {
        // Nor do this person's rows go to them. A cancelled request leaves
        // the contact a contact.
        stop_one(host, &(owner.to_owned(), person.to_owned(), Kind::Rows), why, None).await;
    }
    stop_one(host, &(owner.to_owned(), person.to_owned(), Kind::Connect), why, None).await
}

/// `read`: only that request. A try reads its request and then asks the store
/// whether it must stop; by the time of the answer that one may be over and
/// another begun in its place, which the answer is not about.
async fn stop_one(host: &RoomsHost, key: &Key, why: &'static str, read: Option<&Record>) -> Option<Record> {
    let was = host.connect.record(key)?;
    if was.stage.over() {
        return Some(was);
    }
    let rec = change(host, key, |p| {
        if read.is_none_or(|r| r.is(&p.rec)) {
            p.rec.stage = Stage::Stopped;
            p.rec.reason = Some(why.to_owned());
        }
    })
    .await?;
    if !rec.stage.over() {
        return Some(rec);
    }
    host.drop_connect_envelopes(&rec.envelopes).await;
    host.connect.wake.notify_one();
    Some(rec)
}

/// The person pressed "try now": an open request is tried at once, and one that
/// stopped is taken up again. One that was answered stays as it is.
async fn press(host: &RoomsHost, key: &Key) -> Option<Record> {
    let board = &host.connect;
    let _one = board.starting.lock().await;
    {
        let mut live = lock(&board.live);
        let l = live.get_mut(key)?;
        let was = l.tell.borrow().clone();
        match was.rec.stage {
            Stage::Accepted | Stage::Declined => return Some(was.rec),
            Stage::Stopped => {
                let mut p = was;
                p.rec.stage = if p.rec.community_id.is_some() { Stage::FindingKeys } else { Stage::Preparing };
                p.rec.reason = None;
                p.rec.since_ms = now_ms();
                p.refusal = None;
                tracing::info!("{}; the person pressed try", line(&p.rec, now_ms()));
                l.tell.send_replace(p);
                crate::shared_read::changed();
            }
            _ => say_out(&was.rec.request_id, &was.rec.key_id, "the person pressed try"),
        }
        l.pressed = true;
        l.wait = Duration::ZERO;
        if l.trying {
            l.again = true;
        } else {
            l.due = Some(Instant::now().max(l.ask_from));
        }
    }
    // One that had stopped is open again: that is kept too.
    keep(host, key).await;
    board.wake.notify_one();
    ensure_running(host);
    board.record(key)
}

// ─── What the rooms tell it ─────────────────────────────────────────────────

/// The answer to an invitation was read. `room` is the invitation's room;
/// `accepted` is what they said.
pub(crate) async fn answered(host: &RoomsHost, room: &str, accepted: bool) {
    let Some(key) = host.connect.of_room(room) else { return };
    change(host, &key, |p| {
        p.rec.stage = if accepted { Stage::Accepted } else { Stage::Declined };
        p.rec.reason = None;
        p.rec.waits_on.clear();
    })
    .await;
}

/// **A request ends where there is a chat already.** Another device of the
/// person named the chat with them, or its rows arrived, while the request was
/// looking for a key or waiting for a way: what still waits here does not go,
/// and the request is answered with that chat. (Agent, 2026-12-24: an invitation
/// into a new room left two seconds after the real chat was known, and moved
/// the chat for nothing.) Asked after every mail pass and after another own
/// device named its rooms.
pub(crate) async fn end_where_a_chat_is(host: &RoomsHost, owner: &str) {
    for rec in host.connect.records(owner).into_iter().filter(|r| !r.stage.over()) {
        let there = match host.pair_state(owner, &rec.key_id).await {
            Ok(PairState::Seated(room)) => room.group,
            Ok(PairState::Seating(group)) => group,
            _ => continue,
        };
        if rec.community_id.as_deref() == Some(there.as_str()) {
            continue; // Its own room: its answer ends it.
        }
        let key: Key = (owner.to_owned(), rec.key_id.clone(), Kind::Connect);
        host.drop_connect_envelopes(&rec.envelopes).await;
        tracing::info!(target: LOG_TARGET, "{}: there is a chat with {} already, in room {}; nothing is sent into another one", rec.label(), short(&rec.key_id), short(&there));
        connected(host, &key, there, None).await;
    }
}

/// The person the open request of `room` is for: a decline read there counts
/// only when it is theirs.
pub(crate) fn asked_in(host: &RoomsHost, room: &str) -> Option<String> {
    host.connect.of_room(room).map(|k| k.1)
}

/// An invitation from `person` is held here now: an open request to them is tried
/// at once, and accepts it once it is proven.
pub(crate) fn they_asked(host: &RoomsHost, owner: &str, person: &str) {
    let key: Key = (owner.to_owned(), person.to_owned(), Kind::Connect);
    if host.connect.record(&key).is_some_and(|r| !r.stage.over()) {
        host.connect.due_now(&key);
    }
}

// ─── The loop ───────────────────────────────────────────────────────────────

/// Name where the owner's seed is, and go on with the kept requests. Called
/// where the chat routes are built.
pub(crate) fn configure(host: &RoomsHost, seed_dir: PathBuf) {
    *lock(&host.connect.seed_dir) = Some(seed_dir);
    ensure_running(host);
}

/// The loop ends when dropped here, whatever ended it: the next start runs it
/// again.
struct Running(Arc<Board>);
impl Drop for Running {
    fn drop(&mut self) {
        self.0.running.store(false, Ordering::SeqCst);
    }
}

/// Run the loop unless it runs. Without a runtime (a router built outside one)
/// the first request starts it.
fn ensure_running(host: &RoomsHost) {
    if tokio::runtime::Handle::try_current().is_err() || host.connect.running.swap(true, Ordering::SeqCst) {
        return;
    }
    let host = host.clone();
    crate::workload::spawn_loop("connect_requests", async move {
        let _ends = Running(Arc::clone(&host.connect));
        run(host).await;
    });
}

/// Resolves when a row was admitted from another node, `from` at the earliest;
/// never without a mesh.
async fn row_landed(rows: &mut Option<watch::Receiver<u64>>, from: Instant) {
    tokio::time::sleep_until(from).await;
    let gone = match rows.as_mut() {
        Some(r) => r.changed().await.is_err(),
        None => std::future::pending::<bool>().await,
    };
    if gone {
        *rows = None;
    }
}

/// Resolves at `at`; never for `None`.
async fn at(at: Option<Instant>) {
    match at {
        Some(t) => tokio::time::sleep_until(t).await,
        None => std::future::pending().await,
    }
}

/// The node's one worker for connect requests. With nothing open it waits on a
/// notice and costs nothing. A stop drops the tries that run: the records are
/// on disk and the next start goes on with them.
async fn run(host: RoomsHost) {
    let board = Arc::clone(&host.connect);
    let mut said = false;
    while let Err(r) = load(&host).await {
        if !said {
            tracing::warn!("connect requests: the kept requests are not readable yet ({r}); read again");
            said = true;
        }
        tokio::select! {
            () = crate::node_control::stopping() => return,
            () = tokio::time::sleep(LOAD_AGAIN) => {}
        }
    }
    let mut phase = crate::node_lifecycle::watch_phase();
    let mut rows = host.rows_arriving();
    let mut rows_from = Instant::now();
    let mut linked: BTreeSet<String> = host.linked_nodes();
    let mut link_at = Instant::now() + LINK_LOOK;
    let mut tries: tokio::task::JoinSet<Key> = tokio::task::JoinSet::new();
    loop {
        // A phone in the background starts nothing new (`node_lifecycle`).
        let paused = *phase.borrow_and_update() == Phase::Background;
        if !paused {
            for (key, only_look) in board.take_due(Instant::now()) {
                spawn_try(&host, &mut tries, key, only_look);
            }
        }
        let need = board.need();
        tokio::select! {
            () = crate::node_control::stopping() => break,
            () = board.wake.notified() => {}
            Some(ended) = tries.join_next(), if !tries.is_empty() => {
                if let Ok(key) = ended {
                    board.ended(&key);
                }
            }
            r = phase.changed() => {
                if r.is_ok() && *phase.borrow() == Phase::Foreground {
                    board.all_due();
                }
            }
            () = row_landed(&mut rows, rows_from), if need.finding && !paused => {
                rows_from = Instant::now() + ROWS_SETTLE;
                board.rows_landed();
            }
            () = host.inbox().settled(), if need.sending => settle_sent(&host).await,
            () = tokio::time::sleep_until(link_at), if need.finding && !paused => {
                link_at = Instant::now() + LINK_LOOK;
                let now = host.linked_nodes();
                let new: BTreeSet<String> = now.difference(&linked).cloned().collect();
                if !new.is_empty() {
                    board.nodes_linked(&new);
                }
                linked = now;
                if rows.is_none() {
                    rows = host.rows_arriving();
                }
            }
            () = at(need.next), if !paused => {}
        }
    }
}

/// Run one try in a task of its own; a panic in it ends that try only.
fn spawn_try(host: &RoomsHost, tries: &mut tokio::task::JoinSet<Key>, key: Key, only_look: bool) {
    use futures_util::FutureExt as _;
    let host = host.clone();
    tries.spawn(async move {
        let label = crate::workload::loop_label("connect_requests");
        let work = async {
            if only_look {
                look_here(&host, &key).await;
            } else {
                attempt(&host, &key).await;
            }
        };
        let done = std::panic::AssertUnwindSafe(crate::workload::scoped(&label, work)).catch_unwind().await;
        if done.is_err() {
            let id = host.connect.record(&key).map_or_else(|| "a request".to_owned(), |r| r.label());
            tracing::error!("{id} to {}: a try PANICKED and was given up; it is tried again", short(&key.1));
            host.connect.due_by(&key, Instant::now() + LONGEST_WAIT);
        }
        key
    });
}

/// Rows landed: is one of them the key a request waits for, or the proof of who
/// an invitation is from? A look at this node's own store; nobody is asked, and
/// it does not count as a try.
async fn look_here(host: &RoomsHost, key: &Key) {
    let began = Instant::now();
    let (for_key, for_proof) = match lock(&host.connect.live).get(key) {
        Some(l) => (l.stage() == Stage::FindingKeys, l.proof.is_some()),
        None => return,
    };
    let found = (for_key && host.has_invite_key(&key.1).await) || (for_proof && !host.waits_for_proof(&key.1).await);
    let rest = rest_after_look(began.elapsed());
    if let Some(l) = lock(&host.connect.live).get_mut(key) {
        l.look_from = Instant::now() + rest;
        l.again |= found;
    }
}

// ─── One try ────────────────────────────────────────────────────────────────

/// The rooms' refusal as a reason of a request.
fn reason_of(r: &Refusal) -> &'static str {
    match r.reason {
        "membership.no_mesh" | "membership.mailbox_unavailable" => reason::NOT_CONNECTED,
        "membership.invitee_has_no_binding_key" => reason::KEY_NOT_FOUND,
        "community.author_signer_unavailable" => reason::CANNOT_SIGN,
        reason::SOMEONE_UNPROVEN => reason::SOMEONE_UNPROVEN,
        _ => reason::DEVICE_NOT_READY,
    }
}

/// Why no key was found, from what the nodes answered.
fn reason_of_answers(answers: &[NodeAnswer]) -> &'static str {
    let any = |w: Answer| answers.iter().any(|a| a.answer == w);
    if any(Answer::RowsNotKept) {
        reason::ROWS_NOT_KEPT
    } else if any(Answer::NoKey) {
        reason::KEY_NOT_FOUND
    } else if any(Answer::NoAnswer) || any(Answer::NoRoute) {
        reason::NO_ANSWER
    } else {
        reason::NOBODY_TO_ASK
    }
}

/// Whether the request must stop: the person was blocked, or removed from the
/// contacts, since it was made. Asked before every try and before every send,
/// so an act this process did not see (made just before a restart) counts too.
async fn why_stop(host: &RoomsHost, rec: &Record) -> Option<&'static str> {
    let who = [rec.key_id.clone()];
    if matches!(
        crate::peer_block::gate_claims(&host.engine, &who).await,
        crate::peer_block::ClaimGate::Refused { .. }
    ) {
        return Some(reason::BLOCKED);
    }
    match host.contact_removed_at(&rec.owner, &rec.key_id).await {
        // A mark from before 0.7.7 states no instant (`u64::MAX`): it is older
        // than the request.
        Ok(Some(at)) if at != u64::MAX && at >= rec.started_at_ms => Some(reason::CONTACT_REMOVED),
        _ => None,
    }
}

/// The pen of the request: the one its session opened, or, after a restart,
/// the owner's by the node's owner binding (see the module).
async fn pen_for(host: &RoomsHost, key: &Key) -> Result<Writer, String> {
    if let Some(p) = lock(&host.connect.live).get(key).and_then(|l| l.pen.clone()) {
        return Ok(p);
    }
    let seed_dir = lock(&host.connect.seed_dir)
        .clone()
        .ok_or_else(|| "this process named no place for the owner's key".to_owned())?;
    let node_key = match crate::node_key::wire_identity() {
        Some(w) => w.to_owned(),
        None => crate::self_identity::resolve(&host.engine, "connect_requests").await.map_err(|e| e.to_string())?,
    };
    let pen = crate::room_mail::PenSource::OwnedNode { node_key, seed_dir }.open(host).await?;
    if pen.iss() != key.0 {
        return Err("the key this node opened is another person's than the one who made this request".to_owned());
    }
    if let Some(l) = lock(&host.connect.live).get_mut(key) {
        l.pen = Some(pen.clone());
    }
    Ok(pen)
}

/// The try did not get through: say why, and when it is tried again.
async fn failed(host: &RoomsHost, key: &Key, why: &'static str, refusal: Option<Refusal>, answers: Option<Vec<NodeAnswer>>) {
    // No node is asked about one person twice in a minute: a try before one of
    // them may be asked again would only look here, which rows that land do
    // anyway.
    let nobody_before = if answers.is_some() { host.may_ask_in(&key.1) } else { Duration::ZERO };
    let wait = {
        let mut live = lock(&host.connect.live);
        let Some(l) = live.get_mut(key) else { return };
        l.wait = next_wait(l.wait);
        let wait = l.wait.max(nobody_before);
        l.due = Some(Instant::now() + wait);
        wait
    };
    if let (Some(r), true) = (&refusal, answers.is_none()) {
        // The words above name the kind; this names the cause.
        let id = host.connect.record(key).map(|r| r.label()).unwrap_or_default();
        tracing::info!("{id}: {}: {}", r.reason, r.detail.chars().take(300).collect::<String>());
    }
    let next = now_ms() + u64::try_from(wait.as_millis()).unwrap_or(0);
    change(host, key, |p| {
        p.tries_ended += 1;
        p.refusal = refusal;
        p.rec.tries += 1;
        p.rec.reason = Some(why.to_owned());
        p.rec.next_try_at_ms = Some(next);
        if let Some(a) = answers {
            // It looked for keys and has none, whatever it was before (an
            // invitation whose life ended is sent anew).
            p.rec.stage = Stage::FindingKeys;
            p.rec.waits_on = a;
        }
    })
    .await;
}

/// The two are in one room, or this person's seat in the other's is on its way.
async fn connected(host: &RoomsHost, key: &Key, room: String, reply: Option<String>) {
    change(host, key, |p| {
        p.tries_ended += 1;
        p.refusal = None;
        if reply.is_some() {
            p.reply = reply;
        }
        p.rec.stage = Stage::Accepted;
        p.rec.reason = None;
        p.rec.community_id = Some(room);
        p.rec.waits_on.clear();
    })
    .await;
}

/// **One try**: the room, then a key of the other person's, then the sealed
/// invitation; each step starts from what is already there.
async fn attempt(host: &RoomsHost, key: &Key) {
    let board = &host.connect;
    let Some(rec) = board.record(key).filter(|r| !r.stage.over()) else { return };
    if let Some(why) = why_stop(host, &rec).await {
        stop_one(host, key, why, Some(&rec)).await;
        return;
    }
    if key.2 == Kind::Rows {
        send_rows(host, key, &rec).await;
        return;
    }
    let pressed = lock(&board.live).get_mut(key).is_some_and(|l| std::mem::take(&mut l.pressed));
    let made = {
        let _one = board.preparing.lock().await;
        prepare(host, key, pressed).await
    };
    let Some((pen, room)) = made else { return };
    // The room is there, and whoever waited for it has their answer. What
    // follows may ask other nodes and wait on them: at most two at a time.
    let Ok(_slot) = board.asking.acquire().await else { return };
    send(host, key, &pen, &room, pressed).await;
    ask_for_the_proof(host, key).await;
}

/// An invitation of the person asked for waits for its proof: the rows that
/// prove it are asked for, and looked at again when they land and on a timer.
/// The request itself goes on.
async fn ask_for_the_proof(host: &RoomsHost, key: &Key) {
    let Some(rec) = host.connect.record(key).filter(|r| !r.stage.over()) else { return };
    if lock(&host.connect.live).get(key).is_none_or(|l| l.proof.is_none()) {
        return;
    }
    host.ask_for_rows(&key.1, &rec.label()).await;
    let wait = {
        let mut live = lock(&host.connect.live);
        let Some(l) = live.get_mut(key) else { return };
        let wait = next_wait(l.proof.unwrap_or_default()).max(LEAST_BETWEEN_PROOFS);
        l.proof = Some(wait);
        wait
    };
    host.connect.due_by(key, Instant::now() + wait);
}

/// The other's own invitation; the claim is proven first. With no room of this
/// person's own yet the proof is waited for a short while, so that two people who
/// asked each other at once share one room; then the request goes on.
async fn theirs_or_none(host: &RoomsHost, key: &Key, own: Option<&RoomView>) -> Option<crate::rooms::Invitation> {
    let (owner, other) = (key.0.as_str(), key.1.as_str());
    let look = || async { host.acceptable_invitation(owner, other).await.unwrap_or(Theirs::Waits) };
    let mut theirs = look().await;
    if matches!(theirs, Theirs::Waits) && own.is_none() {
        // Only when a slot is free: it is a courtesy, never a queue.
        if let Ok(_slot) = host.connect.asking.try_acquire() {
            let (h, who) = (host.clone(), other.to_owned());
            let label = host.connect.record(key).map(|r| r.label()).unwrap_or_default();
            crate::workload::spawn_carried(async move { h.ask_for_rows(&who, &label).await });
            let until = Instant::now() + PROOF_WAIT;
            while matches!(theirs, Theirs::Waits) && Instant::now() < until {
                tokio::time::sleep(Duration::from_millis(500)).await;
                theirs = look().await;
            }
        }
    }
    let waits = matches!(theirs, Theirs::Waits);
    if let Some(l) = lock(&host.connect.live).get_mut(key) {
        l.proof = if waits { Some(l.proof.unwrap_or_default()) } else { None };
    }
    match theirs {
        Theirs::Proven(inv) => Some(*inv),
        Theirs::None | Theirs::Waits => None,
    }
}

/// One try of [`Kind::Rows`]: a key of the contact's, then this person's rows
/// sealed to it.
async fn send_rows(host: &RoomsHost, key: &Key, rec: &Record) {
    let board = &host.connect;
    let other = key.1.as_str();
    if !crate::rooms::person_id_reads(other) {
        stop_one(host, key, reason::ID_UNREADABLE, None).await;
        return;
    }
    // A request to the same person looks for the same key: one of the two asks.
    let asked_for = board
        .record(&(key.0.clone(), key.1.clone(), Kind::Connect))
        .is_some_and(|r| matches!(r.stage, Stage::Preparing | Stage::FindingKeys));
    let had_key = host.has_invite_key(other).await;
    if !had_key {
        if asked_for {
            // It wakes with the rows that land; this is for a request that ends
            // without a key.
            board.due_by(key, Instant::now() + LONGEST_WAIT);
            return;
        }
        let Ok(_slot) = board.asking.acquire().await else { return };
        if let Some(l) = lock(&board.live).get_mut(key) {
            l.ask_from = Instant::now() + LEAST_BETWEEN_ASKS;
        }
        let look = host.look_for_keys(other, &rec.label()).await;
        if look.keys.is_empty() {
            let why = reason_of_answers(&look.answers);
            failed(host, key, why, None, Some(look.answers)).await;
            return;
        }
    }
    // Removed or blocked while it looked.
    let Some(rec) = board.record(key).filter(|r| !r.stage.over()) else { return };
    if let Some(why) = why_stop(host, &rec).await {
        stop_one(host, key, why, Some(&rec)).await;
        return;
    }
    if rec.own_rows {
        let pen = match pen_for(host, key).await {
            Ok(p) => p,
            Err(why) => {
                let r = Refusal::new(403, "community.author_signer_unavailable", why);
                failed(host, key, reason::CANNOT_SIGN, Some(r), None).await;
                return;
            }
        };
        match host.send_contact_rows_once(&pen, other).await {
            Ok(0) => tracing::info!("{}: this person's rows had gone to {} already", rec.label(), short(other)),
            Ok(n) => tracing::info!("{}: this person's rows went to {} sealed through the mailbox, to {n} device key(s)", rec.label(), short(other)),
            Err(r) => {
                failed(host, key, reason_of(&r), Some(r), None).await;
                return;
            }
        }
    } else {
        tracing::info!("{}: the key of {} is here; this device has no rows of its own to send (the person's other device sends them)", rec.label(), short(other));
    }
    if had_key {
        // A key alone does not say whose their node is, nor the way to it: an
        // add asks for the contact's rows once in any case.
        let Ok(_slot) = board.asking.acquire().await else { return };
        host.ask_for_rows(other, &rec.label()).await;
    }
    // Their node is needed from now on.
    let _ = host.want_needed_peers("contact_rows").await;
    change(host, key, |p| {
        p.rec.stage = Stage::Stopped;
        p.rec.reason = None;
        p.rec.waits_on.clear();
    })
    .await;
}

/// The room of two: the one already held, the other's own (their invitation
/// waits here, proven to be theirs: it is accepted), or a new one, written down as this pair's
/// before anything can see it. `None`: the try ended here, and said so.
async fn prepare(host: &RoomsHost, key: &Key, pressed: bool) -> Option<(Writer, RoomView)> {
    let (owner, other) = (key.0.as_str(), key.1.as_str());
    let pen = match pen_for(host, key).await {
        Ok(p) => p,
        Err(why) => {
            let r = Refusal::new(403, "community.author_signer_unavailable", why);
            failed(host, key, reason::CANNOT_SIGN, Some(r), None).await;
            return None;
        }
    };
    // Their own invitation may be in the mail this node has not read.
    host.read_waiting_mail(&pen).await;
    let own = match host.pair_state(owner, other).await {
        Ok(PairState::Seated(room)) => {
            connected(host, key, room.group, None).await;
            return None;
        }
        Ok(PairState::Seating(group)) => {
            connected(host, key, group, None).await;
            return None;
        }
        Ok(PairState::Open(room)) => Some(room),
        Ok(PairState::None) if host.catching_up_with(owner, other).await.is_some() => {
            // "There is none" is not known here yet: nothing is founded. Asked
            // again soon; the other device's answer takes a second or two.
            let r = Refusal::new(503, reason::GETTING_CHATS, words(reason::GETTING_CHATS));
            failed(host, key, reason::GETTING_CHATS, Some(r), None).await;
            host.connect.due_by(key, Instant::now() + Duration::from_secs(2));
            return None;
        }
        Ok(PairState::None) => None,
        Err(r) => {
            failed(host, key, reason_of(&r), Some(r), None).await;
            return None;
        }
    };
    if let Some(inv) = theirs_or_none(host, key, own.as_ref()).await {
        accept_theirs(host, key, &pen, &inv).await;
        return None;
    }
    let room = match own {
        Some(r) => {
            // The one remembered for the two is used, whatever state an
            // earlier try left it in; never a further one.
            if pressed || host.quiet_now(owner, Some(&r.group)).await.is_none() {
                let id = host.connect.record(key).map(|r| r.request_id).unwrap_or_default();
                host.complete_pair_room(&r, &pen, &id, other).await;
            }
            r
        }
        None => {
            if !pressed {
                if let Some(why) = host.quiet_now(owner, None).await {
                    failed(host, key, reason::DEVICE_ON_HOLD, Some(Refusal::new(409, "connect.device_on_hold", why)), None).await;
                    return None;
                }
            }
            match host.found_for_pair(&pen, other).await {
                Ok(r) => {
                    change(host, key, |p| p.founded = true).await;
                    r
                }
                Err(r) => {
                    failed(host, key, reason_of(&r), Some(r), None).await;
                    return None;
                }
            }
        }
    };
    let group = room.group.clone();
    change(host, key, |p| {
        if p.rec.community_id.as_deref() != Some(group.as_str()) {
            // What left for another room says nothing about this one.
            p.rec.proposal = None;
            p.rec.envelopes.clear();
            p.rec.sent_at_ms = None;
        }
        p.rec.community_id = Some(group);
        if p.rec.stage == Stage::Preparing {
            p.rec.stage = Stage::FindingKeys;
            p.rec.reason = Some(reason::LOOKING.to_owned());
        }
    })
    .await;
    Some((pen, room))
}

/// They asked first: connecting is accepting their invitation, so the two
/// share one room whoever pressed first.
async fn accept_theirs(host: &RoomsHost, key: &Key, pen: &Writer, inv: &crate::rooms::Invitation) {
    let room = inv.room.as_str();
    match host.accept_proven(pen, inv).await {
        Ok(reply) => {
            change(host, key, |p| p.name = inv.name.clone()).await;
            if let Err(e) = host.note_pair_room(room, &key.1).await {
                tracing::warn!(refusal = %e, "one chat: the accepted room is not noted");
            }
            connected(host, key, room.to_owned(), Some(reply)).await;
        }
        Err(r) if r.reason == "block.inviter_refused" => {
            change(host, key, |p| p.refusal = Some(r)).await;
            stop(host, &key.0, &key.1, reason::BLOCKED).await;
        }
        // The mail pass answered it meanwhile: look again.
        Err(r) if r.reason == "membership.invite_not_found" => host.connect.due_now(key),
        Err(r) => failed(host, key, reason_of(&r), Some(r), None).await,
    }
}

/// The invitation: read what became of the one that left, or find a key and
/// send one.
async fn send(host: &RoomsHost, key: &Key, pen: &Writer, room: &RoomView, pressed: bool) {
    let (owner, other) = (key.0.as_str(), key.1.as_str());
    let Some(rec) = host.connect.record(key).filter(|r| !r.stage.over()) else { return };
    if !rec.introduction.is_empty() {
        host.put_introduction(&rec.introduction).await;
        let given = rec.introduction.clone();
        change(host, key, |p| p.rec.introduction.retain(|h| !given.contains(h))).await;
    }
    if !crate::rooms::person_id_reads(other) {
        let r = Refusal::new(400, "membership.invitee_malformed", "That person's identity couldn't be read.");
        change(host, key, |p| p.refusal = Some(r)).await;
        stop(host, owner, other, reason::ID_UNREADABLE).await;
        return;
    }
    let life = u64::from(INVITE_TTL_S) * 1000;
    if let Some(sent_at) = rec.sent_at_ms.filter(|_| !rec.envelopes.is_empty()) {
        let age = now_ms().saturating_sub(sent_at);
        let (state, why) = host.envelope_state(&rec.envelopes).await;
        // What edge said is kept in memory only; after a restart the record's
        // own stage is what was last heard.
        let state = match (state, rec.stage) {
            (EnvelopeState::Gone, Stage::Delivered) => EnvelopeState::Delivered,
            (EnvelopeState::Gone, Stage::HeldForThem) => EnvelopeState::Held,
            (s, _) => s,
        };
        let pressed_again = pressed && age >= PRESS_SENDS_AGAIN_MS;
        let send_again = match state {
            EnvelopeState::Delivered => pressed_again,
            // A mail node holds an envelope for its life and no longer.
            EnvelopeState::Held => pressed_again || age >= life,
            EnvelopeState::UnderWay => age >= life,
            EnvelopeState::Gone => true,
        };
        if !send_again {
            note_sent(host, key, state, why).await;
            // Looked at again from time to time: a seat another device of this
            // person gave is read then. An invitation nobody answered ends by
            // its own expiry, and is not sent anew by itself.
            if state != EnvelopeState::Delivered || age < PROPOSAL_TTL_MS {
                host.connect.due_by(key, Instant::now() + LONGEST_WAIT.min(Duration::from_millis(life.saturating_sub(age).max(1_000))));
            }
            change(host, key, |p| p.tries_ended += 1).await;
            return;
        }
    }
    if let Some(l) = lock(&host.connect.live).get_mut(key) {
        l.ask_from = Instant::now() + LEAST_BETWEEN_ASKS;
    }
    let look = host.look_for_keys(other, &rec.label()).await;
    if look.keys.is_empty() {
        let why = reason_of_answers(&look.answers);
        let r = Refusal::new(409, "membership.invitee_has_no_binding_key", look.detail);
        failed(host, key, why, Some(r), Some(look.answers)).await;
        return;
    }
    // Cancelled, blocked or removed while it looked.
    let Some(rec) = host.connect.record(key).filter(|r| !r.stage.over()) else { return };
    if let Some(why) = why_stop(host, &rec).await {
        // This person's rows for the contact ask the same before they go.
        stop_one(host, key, why, Some(&rec)).await;
        return;
    }
    // A chat with them became known while it looked.
    end_where_a_chat_is(host, owner).await;
    if host.connect.record(key).is_none_or(|r| r.stage.over()) {
        return;
    }
    if !pressed {
        if let Some(why) = host.quiet_now(owner, Some(&room.group)).await {
            failed(host, key, reason::DEVICE_ON_HOLD, Some(Refusal::new(409, "connect.device_on_hold", why)), None).await;
            return;
        }
    }
    // The same signed proposal while it stands: at the other side the same
    // invitation again, never a second one.
    let again = match &rec.proposal {
        Some(p) => host.send_connect_again(p, &look.keys).await,
        None => Ok(None),
    };
    let sent = match again {
        Ok(Some(s)) => Ok(s),
        Ok(None) => host.send_connect(room, pen, other, &look.keys, &rec.request_id).await,
        Err(r) => Err(r),
    };
    let sent = match sent {
        Ok(s) => s,
        Err(r) => {
            // The key is here; what is missing is the way out.
            change(host, key, |p| p.rec.stage = Stage::Sending).await;
            failed(host, key, reason_of(&r), Some(r), None).await;
            return;
        }
    };
    // This person's own rows for the contact, where an add from before 0.7.7
    // gave up on sending them (one made now has [`Kind::Rows`] for it).
    if host.contact_rows_owed(owner, other).await {
        if let Err(r) = host.send_contact_rows_once(pen, other).await {
            tracing::info!("{}: this person's rows for the contact did not go with the invitation: {r}", rec.label());
        }
    }
    // The rows an add left on their way wait for the same key.
    host.connect.due_now(&(key.0.clone(), key.1.clone(), Kind::Rows));
    let now = now_ms();
    let envelopes = sent.envelopes.clone();
    if let Some(l) = lock(&host.connect.live).get_mut(key) {
        l.wait = Duration::ZERO;
        l.due = Some(Instant::now() + LONGEST_WAIT);
    }
    let after = change(host, key, |p| {
        p.tries_ended += 1;
        p.refusal = None;
        p.rec.stage = Stage::Sending;
        p.rec.reason = None;
        p.rec.tries += 1;
        p.rec.proposal = Some(sent.proposal);
        p.rec.envelopes = sent.envelopes;
        p.rec.sent_at_ms = Some(now);
        // No time is named while it is on its way: it leaves the moment there is
        // a way, and not at the end of its life.
        p.rec.next_try_at_ms = None;
        p.rec.waits_on.clear();
    })
    .await;
    match after {
        // Stopped in the same moment: what still waits here does not go.
        Some(r) if r.stage.over() => host.drop_connect_envelopes(&envelopes).await,
        // Edge may have said what became of it before the record named it.
        _ => settle_sent(host).await,
    }
}

/// What edge said became of a sent invitation.
async fn note_sent(host: &RoomsHost, key: &Key, state: EnvelopeState, why: Option<&'static str>) {
    change(host, key, |p| match state {
        EnvelopeState::Delivered => {
            p.rec.stage = Stage::Delivered;
            p.rec.reason = None;
            p.rec.next_try_at_ms = None;
        }
        EnvelopeState::Held if p.rec.stage != Stage::Delivered => {
            p.rec.stage = Stage::HeldForThem;
            p.rec.reason = None;
            // A mail node keeps it that long; then it is sealed again.
            p.rec.next_try_at_ms = p.rec.sent_at_ms.map(|at| at + u64::from(INVITE_TTL_S) * 1000);
        }
        // The reason stays until something better is known: the outbox hands
        // the envelope over again and again, and each time would be a line.
        EnvelopeState::UnderWay if p.rec.stage == Stage::Sending && why.is_some() => {
            p.rec.reason = why.map(str::to_owned);
        }
        _ => {}
    })
    .await;
}

/// Edge said what became of an envelope: read it for every invitation on its
/// way.
async fn settle_sent(host: &RoomsHost) {
    let sent: Vec<(Key, Vec<String>)> = lock(&host.connect.live)
        .iter()
        .filter_map(|(k, l)| {
            let p = l.tell.borrow();
            (matches!(p.rec.stage, Stage::Sending | Stage::HeldForThem) && !p.rec.envelopes.is_empty())
                .then(|| (k.clone(), p.rec.envelopes.clone()))
        })
        .collect();
    for (key, envelopes) in sent {
        let (state, why) = host.envelope_state(&envelopes).await;
        note_sent(host, &key, state, why).await;
    }
}

// ─── The routes ─────────────────────────────────────────────────────────────

/// The owner's own session; a delegate is not answered (whom a person tried to
/// reach, and who was not shown to them, is theirs alone).
async fn owners_session(st: &ChatState, headers: &HeaderMap) -> Result<Owner, Response> {
    let owner = require_owner(st, headers).await?;
    if owner.caller.actor.is_some() {
        return Err(refuse(StatusCode::FORBIDDEN, "connect.owner_only", "Only you can see and change your connection requests."));
    }
    Ok(owner)
}

fn unavailable(r: &Refusal) -> Response {
    refuse_detail(
        StatusCode::SERVICE_UNAVAILABLE,
        "contacts.store_unavailable",
        "This device could not read its contact records. Nothing was changed. Try again shortly.",
        r,
    )
}

fn not_found() -> Response {
    refuse(StatusCode::NOT_FOUND, "connect.not_found", "There is no such request on this device.")
}

#[derive(Debug, Default, Deserialize)]
struct ListQuery {
    #[serde(default)]
    key_id: Option<String>,
}

/// `GET /v1/contacts/connect-requests[?key_id=]` → `{requests: [entry…],
/// total}`: the requests made here (`out`) and what became of the invitations
/// that arrived (`in`).
async fn list(State(st): State<ChatState>, headers: HeaderMap, Query(q): Query<ListQuery>) -> Response {
    let owner = match owners_session(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    if let Err(r) = load(&st.rooms).await {
        return unavailable(&r);
    }
    let wanted = q.key_id.as_deref().map(str::trim).filter(|k| !k.is_empty());
    let is_wanted = |k: &str| wanted.is_none_or(|w| w == k);
    let mut out: Vec<serde_json::Value> = Vec::new();
    for mut r in st.rooms.connect.records(&owner.key_id) {
        if !is_wanted(&r.key_id) {
            continue;
        }
        // While it looks, what has been answered so far.
        if r.stage == Stage::FindingKeys && r.waits_on.is_empty() {
            r.waits_on = st.rooms.answers_so_far(&r.key_id);
        }
        out.push(r.json());
    }
    match st.rooms.arrivals_of(&owner.key_id).await {
        Ok(a) => out.extend(a.iter().filter(|a| is_wanted(&a.key_id)).map(Arrival::json)),
        Err(r) => return unavailable(&r),
    }
    let total = out.len();
    Json(serde_json::json!({ "requests": out, "total": total })).into_response()
}

/// `POST /v1/contacts/connect-requests/{request_id}/try` → the entry.
async fn try_now(State(st): State<ChatState>, headers: HeaderMap, Path(request_id): Path<String>) -> Response {
    let owner = match owners_session(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    if let Err(r) = load(&st.rooms).await {
        return unavailable(&r);
    }
    let Some(key) = st.rooms.connect.find(&owner.key_id, request_id.trim()) else { return not_found() };
    match press(&st.rooms, &key).await {
        Some(r) => Json(r.json()).into_response(),
        None => not_found(),
    }
}

/// `DELETE /v1/contacts/connect-requests/{request_id}` → the entry, `stopped`
/// (one that was already over stays as it was). The room, if one was made, is
/// left as it is: the node never removes it.
async fn cancel(State(st): State<ChatState>, headers: HeaderMap, Path(request_id): Path<String>) -> Response {
    let owner = match owners_session(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    if let Err(r) = load(&st.rooms).await {
        return unavailable(&r);
    }
    let Some(key) = st.rooms.connect.find(&owner.key_id, request_id.trim()) else { return not_found() };
    match stop(&st.rooms, &key.0, &key.1, reason::CANCELLED).await {
        Some(r) => Json(r.json()).into_response(),
        None => not_found(),
    }
}

/// The routes, merged into the chat router.
pub(crate) fn routes() -> Router<ChatState> {
    use axum::routing::{delete, get, post};
    Router::new()
        .route("/v1/contacts/connect-requests", get(list))
        .route("/v1/contacts/connect-requests/{request_id}", delete(cancel))
        .route("/v1/contacts/connect-requests/{request_id}/try", post(try_now))
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOB: &str = "urn:ietf:params:oauth:ckt:sha-256:BobKeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    fn record() -> Record {
        Record {
            kind: Kind::Connect,
            request_id: "ab12cd34".into(),
            owner: "urn:alice".into(),
            key_id: BOB.into(),
            stage: Stage::FindingKeys,
            reason: None,
            since_ms: 1_000,
            started_at_ms: 1_000,
            next_try_at_ms: None,
            tries: 1,
            community_id: Some("room-1".into()),
            waits_on: Vec::new(),
            proposal: None,
            envelopes: Vec::new(),
            sent_at_ms: None,
            introduction: Vec::new(),
            own_rows: false,
        }
    }

    fn said(node: &str, who: Who, answer: Answer, why: Option<&str>) -> NodeAnswer {
        NodeAnswer {
            node: format!("urn:ietf:params:oauth:ckt:sha-256:{node}zzzz"),
            who,
            answer,
            reason: why.map(str::to_owned),
            offered: 0,
            already_held: 0,
        }
    }

    /// Only eight of a-z0-9 is an id; anything else is ignored and one is made
    /// here, which has that shape too (a line of the log cannot be forged
    /// through the header).
    #[test]
    fn an_id_is_eight_small_letters_and_digits() {
        assert_eq!(read_id("ab12cd34").as_deref(), Some("ab12cd34"));
        assert_eq!(read_id(" ab12cd34 ").as_deref(), Some("ab12cd34"));
        for bad in ["", "ab12cd3", "ab12cd345", "AB12CD34", "ab12cd3-", "ab 2cd34", "ab12cd3\n", "äb12cd3"] {
            assert_eq!(read_id(bad), None, "{bad:?}");
        }
        for _ in 0..50 {
            let id = new_id();
            assert_eq!(read_id(&id).as_deref(), Some(id.as_str()));
        }
        assert_eq!(id_from("the same"), id_from("the same"));
        assert_ne!(id_from("the same"), id_from("another"));
        assert!(read_id(&id_from("x")).is_some());
        let mut h = HeaderMap::new();
        h.insert(HEADER, "ab12cd34".parse().unwrap());
        assert_eq!(id_of(&h), "ab12cd34");
        h.insert(HEADER, "not an id".parse().unwrap());
        assert!(read_id(&id_of(&h)).is_some());
    }

    /// The answer to "must it stop" is about the request it was asked for, and
    /// not about one made for the same person meanwhile.
    #[test]
    fn a_later_request_is_not_the_one_that_was_read() {
        let read = record();
        let mut now = read.clone();
        now.tries += 1;
        now.stage = Stage::Sending;
        assert!(read.is(&now), "the same request, further on");
        now.started_at_ms += 1;
        assert!(!read.is(&now), "begun later under the same call id");
        let mut other = read.clone();
        other.request_id = "zz99zz99".into();
        assert!(!read.is(&other));
    }

    /// The line the two sides are read by: the id, the person and the nodes as
    /// six characters, the stage, the seconds, the reason, the answers.
    #[test]
    fn one_line_tells_where_a_request_stands() {
        let mut r = record();
        r.reason = Some(reason::ROWS_NOT_KEPT.into());
        r.next_try_at_ms = Some(73_000);
        r.waits_on = vec![
            said("SrvOne", Who::ServeNode, Answer::RowsNotKept, Some("not_landed_yet")),
            said("Srv-Tw", Who::ServeNode, Answer::RowsNotKept, Some("not_landed_yet")),
            said("BobDev", Who::TheirDevice, Answer::NoRoute, None),
        ];
        assert_eq!(
            line(&r, 43_000),
            "connect request ab12cd34 to BobKey: finding_keys, 42 s; This person was found, but their details haven't \
             reached this device yet. It keeps trying (connect.rows_not_kept); serve nodes SrvOne, Srv-Tw: rows not kept \
             (not_landed_yet); their device BobDev: no route; next try in 30 s"
        );
        // Never a whole id.
        assert!(!line(&r, 43_000).contains("BobKeyA"));
    }

    /// The entry as agreed with the app: every member, six characters for a
    /// node, the reason beside `rows_not_kept` only, and no other linked node.
    #[test]
    fn the_entry_has_the_agreed_members() {
        let mut r = record();
        r.waits_on = vec![
            said("SrvOne", Who::ServeNode, Answer::RowsNotKept, Some("not_landed_yet")),
            said("BobDev", Who::TheirDevice, Answer::NoRoute, None),
            said("Other1", Who::Other, Answer::NoKey, None),
        ];
        let v = r.json();
        let mut members: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        members.sort_unstable();
        assert_eq!(
            members,
            [
                "community_id", "direction", "key_id", "next_try_at", "reason_id", "request_id", "since", "stage",
                "started_at", "tries", "waits_on"
            ]
        );
        assert_eq!(v["direction"], "out");
        assert_eq!(v["stage"], "finding_keys");
        assert_eq!(
            v["waits_on"],
            serde_json::json!([
                { "who": "serve_node", "id": "SrvOne", "answer": "rows_not_kept", "reason": "not_landed_yet" },
                { "who": "their_device", "id": "BobDev", "answer": "no_route" },
            ])
        );
        assert!(v["next_try_at"].is_null() && v["reason_id"].is_null());
    }

    /// Every reason the code can give has its sentence, once.
    #[test]
    fn every_reason_has_one_sentence() {
        use reason::*;
        let all = [
            LOOKING, NOBODY_TO_ASK, KEY_NOT_FOUND, ROWS_NOT_KEPT, NO_ANSWER, NOT_CONNECTED, NO_ROUTE_YET, BUSY_THERE,
            DEVICE_NOT_READY, CANNOT_SIGN, DEVICE_ON_HOLD, GETTING_CHATS, SOMEONE_UNPROVEN, CANCELLED, CONTACT_REMOVED, BLOCKED, ID_UNREADABLE, IN_BLOCKED,
            IN_IGNORED, IN_DECLINED_BEFORE, IN_ANSWERED_BEFORE, IN_WAITS_ON_DETAILS, IN_NOT_READABLE, IN_FOR_SOMEONE_ELSE, IN_TOO_MANY,
            IN_NOT_SAVED,
        ];
        for id in all {
            assert_eq!(REASONS.iter().filter(|(i, _)| *i == id).count(), 1, "{id}");
            assert_ne!(words(id), id);
        }
        assert_eq!(REASONS.len(), all.len(), "a sentence no code gives");
    }

    /// The waits grow from 30 s to 10 min and stay there.
    #[test]
    fn the_waits_grow_and_are_bounded() {
        let mut w = Duration::ZERO;
        let mut seen = Vec::new();
        for _ in 0..7 {
            w = next_wait(w);
            seen.push(w.as_secs());
        }
        assert_eq!(seen, [30, 60, 120, 240, 480, 600, 600]);
        assert_eq!(rest_after_look(Duration::from_millis(100)), LEAST_BETWEEN_LOOKS);
        assert_eq!(rest_after_look(Duration::from_secs(5)), Duration::from_secs(20), "a busy store is left alone longer");
    }

    /// What the nodes answered decides what the person is told.
    #[test]
    fn the_reason_follows_the_answers() {
        assert_eq!(reason_of_answers(&[]), reason::NOBODY_TO_ASK);
        let not_asked = said("a", Who::ServeNode, Answer::NotAsked, None);
        assert_eq!(reason_of_answers(std::slice::from_ref(&not_asked)), reason::NOBODY_TO_ASK);
        let silent = said("b", Who::TheirDevice, Answer::NoRoute, None);
        assert_eq!(reason_of_answers(&[not_asked.clone(), silent.clone()]), reason::NO_ANSWER);
        let empty = said("c", Who::ServeNode, Answer::NoKey, None);
        assert_eq!(reason_of_answers(&[silent.clone(), empty.clone()]), reason::KEY_NOT_FOUND);
        let offered = said("d", Who::ServeNode, Answer::RowsNotKept, None);
        assert_eq!(reason_of_answers(&[silent, empty, offered]), reason::ROWS_NOT_KEPT);
    }

    /// A record kept by this version reads back, and one with only the members
    /// every version writes does too.
    #[test]
    fn a_kept_record_reads_back() {
        let mut r = record();
        r.waits_on = vec![said("SrvOne", Who::ServeNode, Answer::NoAnswer, None)];
        let text = serde_json::to_string(&r).unwrap();
        assert_eq!(serde_json::from_str::<Record>(&text).unwrap(), r);
        let least = serde_json::json!({
            "request_id": "ab12cd34", "owner": "o", "key_id": "k", "stage": "held_for_them", "since_ms": 1, "started_at_ms": 1
        });
        let r: Record = serde_json::from_value(least).unwrap();
        assert_eq!((r.stage, r.tries, r.envelopes.len()), (Stage::HeldForThem, 0, 0));
    }

    /// The lines written here carry the target the log never collapses.
    #[test]
    fn the_target_is_this_module() {
        assert_eq!(module_path!(), format!("{LOG_TARGET}::tests"));
    }

    /// The board: a try that runs is not taken twice; what comes meanwhile runs
    /// after it; a request that is over is never due.
    #[test]
    fn one_try_at_a_time_and_none_after_the_end() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let b = Board::default();
            let r = record();
            let key = r.key();
            lock(&b.live).insert(key.clone(), Live::new(r.clone(), None, true));
            assert_eq!(b.take_due(Instant::now()), vec![(key.clone(), false)]);
            assert!(b.take_due(Instant::now()).is_empty(), "taken twice");
            b.due_now(&key);
            assert!(b.take_due(Instant::now()).is_empty(), "a second one beside the first");
            b.ended(&key);
            assert_eq!(b.take_due(Instant::now()), vec![(key.clone(), false)], "what came meanwhile is lost");
            b.ended(&key);
            // Rows landed: a look, not a try.
            b.rows_landed();
            assert_eq!(b.take_due(Instant::now()), vec![(key.clone(), true)]);
            b.ended(&key);
            let mut done = r;
            done.stage = Stage::Stopped;
            lock(&b.live).insert(key.clone(), Live::new(done, None, false));
            b.due_now(&key);
            b.all_due();
            b.nodes_linked(&BTreeSet::new());
            assert!(b.take_due(Instant::now()).is_empty(), "a stopped request is tried");
            assert!(!b.works_on("urn:alice", Some(BOB), "room-1"));
        });
    }

    /// The room remembered for two is worked on from the moment the request is
    /// open, before the request has come to it; another room of theirs is not.
    #[test]
    fn the_remembered_room_is_worked_on_from_the_start() {
        let b = Board::default();
        let mut r = record();
        (r.stage, r.community_id) = (Stage::Preparing, None);
        let key = r.key();
        lock(&b.live).insert(key.clone(), Live::new(r.clone(), None, true));
        assert!(b.works_on("urn:alice", Some(BOB), "room-1"));
        assert!(!b.works_on("urn:alice", None, "room-2"), "a room no pair names");
        assert!(!b.works_on("urn:carol", Some(BOB), "room-1"));
        r.community_id = Some("room-1".into());
        lock(&b.live).insert(key, Live::new(r, None, true));
        assert!(b.works_on("urn:alice", Some(BOB), "room-1"));
        assert!(!b.works_on("urn:alice", Some(BOB), "room-2"));
    }

    /// The rows for a contact are a job of their own: never in the owner's
    /// list, no room's, and the log calls them what they are.
    #[test]
    fn the_rows_for_a_contact_are_not_a_request() {
        let b = Board::default();
        let mut r = record();
        (r.kind, r.community_id) = (Kind::Rows, None);
        lock(&b.live).insert(r.key(), Live::new(r.clone(), None, false));
        assert!(b.records("urn:alice").is_empty());
        assert!(b.find("urn:alice", "ab12cd34").is_none());
        assert!(!b.works_on("urn:alice", Some(BOB), "room-1"));
        assert_eq!(b.take_due(Instant::now()), vec![(r.key(), false)], "the loop works on it all the same");
        assert_eq!(line(&r, 43_000), "contact rows ab12cd34 to BobKey: finding_keys, 42 s");
        r.stage = Stage::Stopped;
        assert_eq!(line(&r, 43_000), "contact rows ab12cd34 to BobKey: done, 42 s");
        r.reason = Some(reason::BLOCKED.into());
        assert!(line(&r, 43_000).starts_with("contact rows ab12cd34 to BobKey: stopped, 42 s"));
    }

    /// A request whose invitation is on its way looks at the rows that land only
    /// while an invitation of that person waits for its proof.
    #[test]
    fn a_proof_is_waited_for_at_any_stage() {
        let b = Board::default();
        let mut r = record();
        r.stage = Stage::Delivered;
        let key = r.key();
        lock(&b.live).insert(key.clone(), Live::new(r, None, false));
        let _ = b.take_due(Instant::now());
        b.ended(&key);
        b.rows_landed();
        assert!(!b.need().finding && b.take_due(Instant::now()).is_empty());
        if let Some(l) = lock(&b.live).get_mut(&key) {
            l.proof = Some(Duration::ZERO);
        }
        b.rows_landed();
        assert!(b.need().finding);
        assert_eq!(b.take_due(Instant::now()), vec![(key, true)], "a look, not a try");
    }

    /// Only an entry about something that arrived carries `inviter_proven`.
    #[test]
    fn an_arrival_says_whether_it_is_proven() {
        let mut a = Arrival {
            request_id: "ab12cd34".into(),
            owner: "urn:alice".into(),
            key_id: BOB.into(),
            room: "room-1".into(),
            proposal: "00".into(),
            stage: Stage::Arrived,
            reason: None,
            since_ms: 1,
            started_at_ms: 1,
            proven: None,
        };
        assert!(a.json()["inviter_proven"].is_null() && a.json().get("inviter_proven").is_some());
        a.proven = Some(false);
        assert_eq!(a.json()["inviter_proven"], false);
        assert!(record().json().get("inviter_proven").is_none());
    }

    /// A node that links is asked within the minute too, unless it had named
    /// rows.
    #[test]
    fn a_node_that_links_may_be_asked_again() {
        let b = Board::default();
        let at = std::time::Instant::now();
        let k = |n: &str| (BOB.to_owned(), n.to_owned());
        lock(&b.asks).extend([(k("empty"), (at, false)), (k("named"), (at, true)), (k("away"), (at, false))]);
        b.nodes_linked(&BTreeSet::from(["empty".to_owned(), "named".to_owned()]));
        let mut left: Vec<String> = lock(&b.asks).keys().map(|(_, n)| n.clone()).collect();
        left.sort();
        assert_eq!(left, ["away", "named"]);
    }
}
