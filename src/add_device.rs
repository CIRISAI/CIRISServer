//! **Add a device** (0.6 rev 19, on edge v47.0.0 and persist 62): a new device
//! joins its person's identity as a device occurrence, peer to peer, with the
//! owner's consent shown as one code on both screens.
//!
//! Edge 47 replaced 0.5's opaque introduction with a held join request:
//!
//! * **The owner's node (A).** The owner opens "add a device"
//!   (`POST /v1/self/add-device`): this answers the person's contact code
//!   (a CIRIS-V4 user code naming this node with its transport keys, Verify's
//!   encoder) for the new device to scan or paste. A join arrives as edge's
//!   request kind [`JOIN_KIND`]; edge's request door runs its fixed checks
//!   (rates, one pending request per verified sender key, the `join_proof`
//!   signature over the link's handshake transcript) and HOLDS it. Both ends
//!   show the same pairing code (edge `pairing_code(link)`, streamed by
//!   `pairing_events()`); the owner compares them and confirms or denies over
//!   HTTP (`POST /v1/self/add-device/{link}/confirm|deny`). Only a confirm
//!   releases the join to [`JoinHandler`], which seats the device under the
//!   person with persist's producers ([`crate::rooms::RoomsHost::seat_device`]:
//!   the device key's `key:record` issued by the person, and the person's
//!   voice of the `DeviceUnderPerson` `identity:occurrence`). A deny, an
//!   expiry, or a code shown while "add a device" is closed writes nothing.
//! * **The new device (B).** `POST /v1/setup/add-device {code}` (loopback,
//!   first run): mint the device key for the person the code names, draft its
//!   record issued by the person, and send the join to the code's node with
//!   `MeshHandle::request` (it dials and keys a stranger's link on first
//!   contact). With `"via": "contact_code"` it first dials the code itself
//!   (`MeshHandle::dial_contact_code`, a named wait called again) and sends
//!   the join on that link: the offline / LAN path. The pairing code shows in
//!   `GET /v1/setup/add-device`. On the owner's confirm, B signs the device
//!   key's own voice of the occurrence (`further_voice`) and sends it back on
//!   request kind [`SEAT_KIND`]; A puts it and answers the person's rows B
//!   needs; B puts the same rows. The device is then a live device of the
//!   person on both nodes (persist `seats::devices_of`).
//!
//! Every refusal has an id and English ([`TEXTS`]). No key material crosses:
//! the device key stays on B, the person's pen on A.
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::extract::{Path as AxPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use ciris_edge::mesh::frame::Status;
use ciris_edge::mesh::link::LinkHandle;
use ciris_edge::mesh::node::{IncomingRequest, RequestHandler};
use ciris_edge::mesh::wire::anchor::DialError;
use ciris_edge::mesh::wire::pairing::{PairingError, PairingEvent};
use ciris_edge::store_port::ContactCode;
use ciris_persist::prelude::Engine;
use ciris_verify_core::cde::{self, Value};
use serde::{Deserialize, Serialize};

use crate::auth::refusal::{refuse, refuse_detail};
use crate::gone::persist::federation::SignedKeyRecord;
use crate::mesh_runtime::MeshRuntime;
use crate::rooms::{RoomsHost, Writer};

/// The device-join request kind: edge holds this kind, and only this kind,
/// for the owner's confirm (`ciris_edge::mesh::node::JOIN_REQUEST_KIND`).
pub const JOIN_KIND: u32 = ciris_edge::mesh::node::JOIN_REQUEST_KIND;
/// The server's second round of a confirmed join: the device's voice of its
/// occurrence, and the person's rows it needs. Not held by edge.
pub const SEAT_KIND: u32 = 0x0000_0A02;
/// The payload version.
pub const PAYLOAD_V: u64 = 1;
/// The default and longest "add a device" window on the owner's node.
pub const WINDOW_DEFAULT: Duration = Duration::from_secs(10 * 60);
/// See [`WINDOW_DEFAULT`].
pub const WINDOW_MAX: Duration = Duration::from_secs(30 * 60);
/// How long the new device waits for the owner: edge's pairing code lives
/// `PAIRING_TTL_MS`; the request waits a little longer so an expiry comes
/// back by its name, not as a timeout.
pub const JOIN_TIMEOUT: Duration =
    Duration::from_millis(ciris_edge::mesh::wire::pairing::PAIRING_TTL_MS + 20_000);
/// How long one second-round request waits.
pub const SEAT_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a contact-code dial is called again while edge answers a wait.
pub const CONTACT_DIAL_WAIT: Duration = Duration::from_secs(20);
/// How long a join whose link is not up yet is asked again.
pub const DIAL_RETRY: Duration = Duration::from_secs(45);
/// How long the owner session a join earned waits to be collected.
pub const JOIN_SESSION_TTL: Duration = Duration::from_secs(15 * 60);
/// How long A keeps a seated-but-unvoiced device for its second round.
pub const AWAIT_TTL: Duration = Duration::from_secs(15 * 60);
/// What an answer may carry (edge's `MAX_OPAQUE_PAYLOAD` is 8 KiB; the rest
/// is the map around it).
const ANSWER_BUDGET: usize = 7_600;
/// The most statements about its owner one node takes from another at a join.
const NODE_ROWS_MAX: u64 = 16;
/// A node asks its person's other nodes for the person's rooms this long
/// after it starts, then this often (CIRISServer#976). A node whose key in a
/// room becomes seated also tells them at once, so the timer is only for a
/// telling that was missed (a node that was away).
pub const FOLLOW_FIRST: Duration = Duration::from_secs(5);
pub const FOLLOW_EVERY: Duration = Duration::from_secs(300);
/// The same while another device of the person has not named its rooms since
/// this node came up, or a room this node took a key in does not read here yet.
pub const FOLLOW_WHILE_OWED: Duration = Duration::from_secs(30);
/// A follow pass another node refused or did not answer is run again after
/// this long, at most [`FOLLOW_QUICK_TRIES`] times in a row.
pub const FOLLOW_QUICK: Duration = Duration::from_secs(10);
/// See [`FOLLOW_QUICK`].
pub const FOLLOW_QUICK_TRIES: u32 = 6;
/// How long after the word that this node's rooms changed was not taken it is said
/// again. A device on 0.7.10 that was just added does not read this node as its
/// person's before it holds the key of the agent that runs here: it refused the
/// word for some seconds, and heard of a new room five minutes later (Agent,
/// 2026-12-29).
const TELL_AGAIN: [Duration; 5] =
    [Duration::from_secs(5), Duration::from_secs(10), Duration::from_secs(20), Duration::from_secs(40), Duration::from_secs(80)];
/// The first catch-up pass after start (persist `owed_by`, CIRISServer#985).
pub const OWED_FIRST: Duration = Duration::from_secs(15);
/// Catch-up passes after that: what a person owes is read from the rows and
/// the duties this node can sign or seal are done.
pub const OWED_EVERY: Duration = Duration::from_secs(20);
/// The shortest rest between two catch-up passes, and how many times as long
/// as the last pass took the rest is ([`owed_rest`]).
const OWED_REST: Duration = Duration::from_secs(1);
const OWED_REST_TIMES: u32 = 4;
/// A contact a request on this node began adding this recently is left to that
/// request: it addresses the rows itself, and a second ask would sign them
/// twice ([`note_contact_added`]).
pub const CONTACT_SETTLES: Duration = Duration::from_secs(120);
/// Before a contact's rows are asked of the person's other device again. Each
/// ask that reaches it signs new rows there, so the wait doubles, up to
/// [`CONTACT_ASK_MAX`].
pub const CONTACT_ASK_AGAIN: Duration = Duration::from_secs(600);
/// See [`CONTACT_ASK_AGAIN`].
pub const CONTACT_ASK_MAX: Duration = Duration::from_secs(6 * 3600);
/// Contacts asked about in one catch-up pass: each ask may wait on the mesh.
pub const CONTACTS_A_PASS: usize = 3;
/// Bytes of a held invitation's text carried in one seat answer (edge
/// refuses an answer over its opaque payload bound).
const INVITE_PART: usize = 6_000;
/// The largest invitation text a device takes from another (edge's sealed
/// envelope bound is 48 KiB).
const INVITE_MAX: usize = 64 * 1024;
/// How long a join waits for what the person's list stands on, once this node is
/// theirs.
const LIST_COMES_WITHIN: Duration = Duration::from_secs(45);
/// How long the telling waits for each of the person's other nodes.
pub const TELL_TIMEOUT: Duration = Duration::from_secs(10);
/// Device classes a person's device may state (persist refuses `agent`).
pub const DEVICE_CLASSES: &[&str] = &["phone", "laptop", "server", "embedded", "service"];

/// Every id this module answers, with its English. A name edge refuses a
/// join with is mapped to one of these ([`edge_reason`]).
pub const TEXTS: &[(&str, &str)] = &[
    ("add_device.no_transport", "This device isn't connected to the CIRIS network right now, so it can't reach your other device. Try again in a moment."),
    ("add_device.owner_binding_unavailable", "Your other device couldn't sign this device's ownership. The device is added; open its settings to claim it."),
    ("add_device.node_owned_by_another", "This device already belongs to someone else, so it was added to you without changing who owns it."),
    ("add_device.node_owner_refused", "This device was added, but it couldn't record you as its owner."),
    ("add_device.join_in_flight", "This device is already asking to join. Wait for that request to finish, or cancel it."),
    ("add_device.malformed_code", "That code didn't come through whole. Show the code on your other device again and use the new one."),
    ("add_device.code_too_old", "That code is too old for adding a device. Open Add a device on your other device to get a new code."),
    ("add_device.not_a_person_code", "That isn't a person's code. Use the code your other device shows under Add a device."),
    ("add_device.code_names_no_node", "That code names no device to reach. Use the code your other device shows under Add a device."),
    ("add_device.own_node", "That code is this device's own. Use the code your other device shows."),
    ("add_device.device_class_unknown", "That kind of device isn't one a person's device can be."),
    ("add_device.malformed_body", "The request to add a device is malformed."),
    ("add_device.session_not_ready", "This device isn't yours yet, so there is no sign-in to collect."),
    ("add_device.session_pickup_invalid", "That sign-in can only be collected by the app that asked to join."),
    ("add_device.session_collected", "This device's sign-in was already collected, or its time ran out. Sign in with your key."),
    ("add_device.request_unknown", "That request isn't waiting any more. To add that device, send a new request from it."),
    ("add_device.not_waiting", "That join request was already decided."),
    ("add_device.needs_another_device", "Another of your devices would have to agree before a new one can be added, and CIRIS can't ask it for that yet."),
    ("add_device.owner_pen_unavailable", "This device can't sign for you right now, so it can't add the device. Approve from the device that holds your key."),
    ("add_device.delegated_session", "Only you can add a device to your identity; a delegated session can't."),
    ("add_device.not_confirmed_here", "This device did not confirm that join."),
    ("add_device.not_this_person", "That device asked to join a different person."),
    ("add_device.join_pending", "That device already has a request waiting. Wait a moment, then make a new code and try again."),
    ("add_device.not_awaiting", "No join from that device is waiting to finish here."),
    ("add_device.record_malformed", "The new device's key record couldn't be read."),
    ("add_device.record_not_issued_by_the_person", "The new device's key record is not issued by you."),
    ("add_device.record_not_a_device_key", "That key can't be a person's device."),
    ("add_device.occurrence_refused", "Your device record for the new device could not be made."),
    ("add_device.voice_malformed", "The new device's answer couldn't be read."),
    ("add_device.voice_not_the_devices", "The new device's answer is not its own."),
    ("add_device.seat_failed", "The new device could not be added."),
    ("add_device.denied", "The other device didn't approve this: the codes didn't match, it was declined, or its window to add devices had closed. Start again from that device."),
    ("add_device.expired", "Nobody confirmed the code in time. Start again on both devices."),
    ("add_device.refused", "Your other device refused the request."),
    ("add_device.owner_busy", "Your other device is busy. Try again in a minute."),
    ("add_device.unreachable", "This device couldn't reach your other device. Keep CIRIS open on both devices, on the same network if you can, then try again."),
    ("add_device.unexpected", "This device couldn't read your other device's answer. Update CIRIS on both devices, then try again."),
    ("add_device.contact_dial_waiting", "This device couldn't dial the code yet. Keep both devices on the same network and try again."),
    ("add_device.contact_dial_refused", "This device couldn't dial that code."),
    ("add_device.cancelled", "You cancelled adding this device."),
];

/// The English beside an id of [`TEXTS`].
#[must_use]
pub fn text(id: &str) -> &'static str {
    TEXTS
        .iter()
        .find(|(i, _)| *i == id)
        .map_or("The device could not be added.", |(_, t)| t)
}

/// The id a name edge (or the owner's node) refused a request with maps to.
#[must_use]
pub fn edge_reason(token: &str) -> &'static str {
    const EDGE: &[(&str, &str)] = &[
        ("mesh_pairing_denied", "add_device.denied"),
        ("mesh_pairing_expired", "add_device.expired"),
    ];
    EDGE.iter()
        .find(|(t, _)| *t == token)
        .map(|(_, id)| *id)
        .or_else(|| TEXTS.iter().map(|(i, _)| *i).find(|i| *i == token))
        .unwrap_or("add_device.refused")
}

fn s(v: &str) -> Value {
    Value::Text(v.to_owned())
}

fn b(v: &[u8]) -> Value {
    Value::Bytes(v.to_vec())
}

fn text_of(v: &Value, k: &str) -> Option<String> {
    v.get_text(k).and_then(Value::as_text).map(str::to_owned)
}

fn bytes_of(v: &Value, k: &str) -> Option<Vec<u8>> {
    v.get_text(k).and_then(Value::as_bytes).map(<[u8]>::to_vec)
}

fn said(id: &'static str, detail: impl std::fmt::Display) -> (Status, Vec<u8>) {
    tracing::info!(reason = id, detail = %detail, "add-device: a request refused");
    (Status::Refused(id.to_owned()), Vec::new())
}

// ─── state ─────────────────────────────────────────────────────────────────

/// Where a code shown on the owner's node stands.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", tag = "state")]
pub enum Shown {
    /// The code is on screen; a join is held (or about to be) for the owner.
    Held,
    /// The owner confirmed; the join is released to the seat.
    Confirmed,
    /// Seated under the person; the device's own voice is awaited.
    AwaitingVoice { device_key_id: String },
    /// The device is a live device of the person here.
    Seated { device_key_id: String },
    /// The owner denied.
    Denied,
    /// Nobody decided in time.
    Expired,
    /// The link went away with nothing decided.
    Gone,
    /// The seat failed, by id.
    Failed { reason_id: String, detail: String },
}

#[derive(Debug, Clone)]
struct Code {
    digits: String,
    words: Vec<String>,
    at: Instant,
    state: Shown,
}

struct Awaiting {
    row: ciris_persist::federation::edition2::names::RowId,
    /// The person's statement of that row, as the join's answer carried it:
    /// answered again to a second join of the same device from the same node
    /// (CIRISServer#1029: the first answer was lost on the way).
    statement: Vec<u8>,
    /// The device key's record the seat was written against (the one the
    /// first join carried). A second join carries a NEW record of the same
    /// key, asserted after the seat's statement; the device then held a
    /// record younger than the statement that seats its key and did not read
    /// itself as seated (CIRISServer#996 round 3). The first record rides
    /// the second answer's carried rows.
    record: Vec<u8>,
    sender: String,
    person: String,
    link: u64,
    carry: Vec<Vec<u8>>,
    /// 0.6 rev 20: the person's statement of the owner binding of the new
    /// device's node (signed with the pen the owner confirmed with), or why
    /// there is none.
    owner_binding: Result<NodeBindings, String>,
    at: Instant,
}

/// The person's two statements of the owner binding of a new device's node.
/// Whether everybody may see that the device is the person's is its owner's
/// choice, for each device by itself (owner, 2026-09-25), and the app asks it
/// after the join. So the device is bound by the private one, and keeps the
/// public one until its owner announces it: it holds no key that could sign it.
#[derive(Debug, Clone)]
struct NodeBindings {
    /// At `self`.
    private: Vec<u8>,
    /// At `federation`.
    public: Vec<u8>,
}

/// Where the new device's join stands (`GET /v1/setup/add-device`).
#[derive(Debug, Clone, Serialize, Default)]
pub struct Progress {
    /// `idle | dialling | waiting_for_owner | seating | seated | denied |
    /// expired | failed | cancelled`.
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digits: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub words: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub person: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_node: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_key_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub link: Option<u64>,
    /// Edge's named wait while a contact-code dial is called again.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub waiting_on: Option<String>,
    /// Whether the owner's node read the device as seated after its voice.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seated_at_owner: Option<bool>,
    /// 0.6 rev 20: whether this device's NODE is now the person's:
    /// `bound` (its owner reading names the person), `already_owned` (it was
    /// already theirs), `owned_by_another` (left alone) or `refused`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_owner: Option<String>,
    /// The id of a `refused` or `owned_by_another` node owner, with its English
    /// in [`TEXTS`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_owner_reason_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_owner_detail: Option<String>,
    /// The owner session this join earned on this device: `waiting` (collect
    /// it with `POST /v1/setup/add-device/session`), `collected`, or
    /// `unavailable` (the owner's account could not be written here). Absent
    /// until the node is the person's.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    /// Only in the answer to `POST /v1/setup/add-device`: what collects the
    /// session. Never shown again.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_pickup: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl Progress {
    fn terminal(&self) -> bool {
        !matches!(self.state.as_str(), "dialling" | "waiting_for_owner" | "seating")
    }
}

struct Outgoing {
    progress: Progress,
    /// The link the join goes on, when the contact-code dial named it.
    expect_link: Option<u64>,
    /// 0.6 rev 20: the owner's node this join dials (its destination and key):
    /// a code is this join's only when its link goes to that node.
    target_destination: [u8; 16],
    target_node: String,
    task: Option<tokio::task::AbortHandle>,
    /// The secret the join's caller was answered with: it alone collects the
    /// owner session this join earns (`POST /v1/setup/add-device/session`).
    pickup: String,
    /// The owner's account on this node once the join made the node theirs,
    /// and when; taken by the one collection.
    session_for: Option<(String, Instant)>,
}

/// Most links remembered as moved ([`HostState::moved`]).
const MOVED_CAP: usize = 64;

#[derive(Default)]
struct HostState {
    window_until: Option<Instant>,
    codes: BTreeMap<u64, Code>,
    pens: HashMap<u64, Writer>,
    awaiting: HashMap<String, Awaiting>,
    outgoing: Option<Outgoing>,
    /// Links whose code moved to another link (edge's `Moved`), oldest
    /// first: `(from, to)`. The owner's screen may still name `from`
    /// (CIRISServer#1080: a deny by the link the owner was shown answered
    /// 404 once the code had moved).
    moved: Vec<(u64, u64)>,
}

impl HostState {
    fn open(&self) -> bool {
        self.window_until.is_some_and(|w| Instant::now() < w)
    }

    fn outgoing_live(&self) -> bool {
        self.outgoing.as_ref().is_some_and(|o| !o.progress.terminal())
    }

    /// The link a code shown on `link` is on now: `link` itself, or the link
    /// its code moved to (followed a bounded number of hops).
    fn current(&self, link: u64) -> u64 {
        let mut at = link;
        for _ in 0..8 {
            if self.codes.contains_key(&at) {
                break;
            }
            match self.moved.iter().rev().find(|(f, _)| *f == at) {
                Some((_, to)) if *to != link => at = *to,
                _ => break,
            }
        }
        at
    }

    /// A code shown on `link` for a join edge holds there. A link whose
    /// earlier join was decided (denied, expired, gone, failed, confirmed or
    /// seated) shows a NEW join: edge removed the earlier one's slot when it
    /// was decided. Its row is replaced, so the owner sees the new request
    /// and can confirm it (CIRISServer#996: a retry on the same link after a
    /// denied or unanswered first request was held by edge, never shown, and
    /// expired). A row still held is the same join and is left as it is.
    fn hold(&mut self, link: u64, fresh: Code) {
        match self.codes.get(&link) {
            Some(old) if old.state == Shown::Held => {}
            Some(old) => {
                tracing::info!(link, was = ?old.state, "add-device: a new join is held on a link whose earlier join was decided; it is shown");
                self.codes.insert(link, fresh);
            }
            None => {
                self.codes.insert(link, fresh);
            }
        }
    }

    /// `from`'s code moved to `to`.
    fn note_moved(&mut self, from: u64, to: u64) {
        self.moved.retain(|(f, _)| *f != from);
        self.moved.push((from, to));
        if self.moved.len() > MOVED_CAP {
            self.moved.remove(0);
        }
    }

    fn sweep(&mut self) {
        self.awaiting.retain(|_, a| a.at.elapsed() < AWAIT_TTL);
        if self.window_until.is_some_and(|w| Instant::now() >= w) {
            self.window_until = None;
        }
        let stale = Duration::from_secs(3600);
        self.codes.retain(|_, c| c.state == Shown::Held || c.at.elapsed() < stale);
    }
}

/// The add-device host of one node: its rooms (persist's producers), its mesh,
/// and the joins in flight either way.
pub struct AddDevice {
    rooms: RoomsHost,
    mesh: Arc<MeshRuntime>,
    st: Mutex<HostState>,
    /// Told to take this node's own key in the person's rooms it lacks one
    /// in: by the timer's task, and by another node of the person.
    follow: tokio::sync::Notify,
    /// One such pass at a time.
    following: tokio::sync::Mutex<()>,
    follow_task: Mutex<Option<tokio::task::AbortHandle>>,
    /// A follow pass was refused or unanswered by another node of the
    /// person: the loop tries again soon, not at its five-minute timer.
    follow_again: std::sync::atomic::AtomicBool,
    /// The home's user seed directory: where this node opens its person's
    /// pen for an act another node of the person asks of it (set by the
    /// routes, which know it).
    seed_dir: std::sync::OnceLock<std::path::PathBuf>,
    /// When a contact's rows may be asked for again, and how often they were
    /// ([`Self::address_owed_contacts`]). In memory: a restart asks once more.
    contact_asks: Mutex<HashMap<String, (Instant, u32)>>,
    /// What the catch-up pass has seen of the rows that arrive (0.7.7).
    arrivals: tokio::sync::Mutex<crate::rooms::ArrivalsMark>,
    /// What the person owes, as last read, while no statement changes.
    owes: crate::shared_read::KeptReadings<Arc<ciris_persist::ask::owed::OwedReading>>,
}

/// The contacts a request on this node began adding, and when
/// ([`note_contact_added`]). In memory: a restart forgets them, and a catch-up
/// pass then asks at once; once the add's own rows are written the rows say
/// so (`stated`) and nothing more is asked.
static CONTACT_ADDS: std::sync::OnceLock<Mutex<HashMap<String, Instant>>> = std::sync::OnceLock::new();

/// A request on this node began adding `contact` (a person). That request
/// addresses the rows itself, so the catch-up leaves the contact alone for
/// [`CONTACT_SETTLES`] ([`contacts_settling`]).
///
/// The add is noted here, and not read from the dial hint's `recorded_at_ms`,
/// because that field is when the hint record was last WRITTEN: edge writes it
/// again on every dial by the code, and a contact with no link is re-dialled
/// about once a minute. Read as the time of the add, it made an offline
/// contact look newly added for as long as it was offline and two minutes
/// more, so a second device was not addressed to the contact until after the
/// contact's first direct-link request had been refused (CIRISServer#1086).
pub fn note_contact_added(contact: &str) {
    let mut adds = CONTACT_ADDS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    adds.insert(contact.to_owned(), Instant::now());
}

/// The request adding `contact` did not address the rows (the person's pen
/// is not here and their other node did not answer): the catch-up need not
/// leave the contact alone, so it is forgotten and the next pass addresses
/// it (CIRISServer#1020: accepted on a second device while the first is
/// away).
pub fn forget_contact_added(contact: &str) {
    if let Some(adds) = CONTACT_ADDS.get() {
        adds.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(contact);
    }
}

/// The contacts a request on this node began adding within
/// [`CONTACT_SETTLES`] of `now`. Older notes are dropped.
fn contacts_settling(now: Instant) -> std::collections::BTreeSet<String> {
    let Some(adds) = CONTACT_ADDS.get() else { return std::collections::BTreeSet::new() };
    let mut adds = adds.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    adds.retain(|_, at| now.saturating_duration_since(*at) < CONTACT_SETTLES);
    adds.keys().cloned().collect()
}

/// The contacts (person, node) this node's own owner binding is not addressed
/// to yet. `stated`: the contacts it is addressed to, as the rows say.
/// `settling`: the contacts a request on this node is adding now
/// ([`contacts_settling`]). One entry a person; a bare node, the person
/// themselves and a contact in `settling` are left out. When a hint record was
/// written decides nothing ([`note_contact_added`]).
fn contacts_unaddressed(
    hints: &[ciris_persist::federation::edition2::contact::DialHints],
    stated: &std::collections::BTreeSet<String>,
    person: &str,
    settling: &std::collections::BTreeSet<String>,
) -> Vec<(String, String)> {
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    for h in hints {
        let Some(contact) = h.identity.as_deref() else { continue };
        if contact == person || stated.contains(contact) || settling.contains(contact) {
            continue;
        }
        out.entry(contact.to_owned()).or_insert_with(|| h.node.clone());
    }
    out.into_iter().collect()
}

/// When the person ended `contact`, if after `accepted_ms` (this device's
/// latest acceptance of it): `ends` is `RoomsHost::contact_ends`. An end at
/// or before the acceptance was answered by it (CIRISServer#956).
fn contact_ended_after(ends: &BTreeMap<String, u64>, contact: &str, accepted_ms: u64) -> Option<u64> {
    ends.get(contact).copied().filter(|end| *end > accepted_ms)
}

/// The accepted contacts this device's owner binding is not addressed to,
/// as the last catch-up pass found them ([`unaddressed_changes`]).
static UNADDRESSED: std::sync::OnceLock<Mutex<std::collections::BTreeSet<String>>> = std::sync::OnceLock::new();

/// Keep `now` as the unaddressed set in `last`, and answer what changed:
/// (contacts that became unaddressed, contacts that no longer are). Logged
/// once per change, not at every pass (CIRISServer#1020, #1040).
fn unaddressed_changes(
    last: &mut std::collections::BTreeSet<String>,
    now: std::collections::BTreeSet<String>,
) -> (Vec<String>, Vec<String>) {
    let came: Vec<String> = now.difference(last).cloned().collect();
    let went: Vec<String> = last.difference(&now).cloned().collect();
    *last = now;
    (came, went)
}

/// How long the catch-up rests after a pass that took `took`, also when a
/// contact asks for the next one ([`RoomsHost::contact_came`]).
fn owed_rest(took: Duration) -> Duration {
    took.saturating_mul(OWED_REST_TIMES).clamp(OWED_REST, OWED_EVERY)
}

/// How long after ask number `asked` (from 1) a contact's rows wait.
fn contact_ask_wait(asked: u32) -> Duration {
    CONTACT_ASK_AGAIN.saturating_mul(1u32 << asked.saturating_sub(1).min(16)).min(CONTACT_ASK_MAX)
}

/// The host this process installed, for a route outside the add-device
/// routes (the contact add asks the person's other nodes through it).
static CURRENT: std::sync::OnceLock<std::sync::Weak<AddDevice>> = std::sync::OnceLock::new();

/// The installed host, while it lives.
#[must_use]
pub fn current() -> Option<Arc<AddDevice>> {
    CURRENT.get().and_then(std::sync::Weak::upgrade)
}

impl AddDevice {
    fn lock(&self) -> std::sync::MutexGuard<'_, HostState> {
        self.st.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Install the host on a running mesh: the handlers of [`JOIN_KIND`] and
    /// [`SEAT_KIND`], and the pairing-event pump. `None` when the pairing
    /// events were already taken.
    pub async fn install(rooms: RoomsHost, mesh: Arc<MeshRuntime>) -> Option<Arc<Self>> {
        let events = mesh.take_pairing_events()?;
        let me = Arc::new(Self {
            rooms,
            mesh: Arc::clone(&mesh),
            st: Mutex::new(HostState::default()),
            follow: tokio::sync::Notify::new(),
            following: tokio::sync::Mutex::new(()),
            follow_task: Mutex::new(None),
            follow_again: std::sync::atomic::AtomicBool::new(false),
            seed_dir: std::sync::OnceLock::new(),
            contact_asks: Mutex::new(HashMap::new()),
            arrivals: tokio::sync::Mutex::default(),
            owes: crate::shared_read::KeptReadings::default(),
        });
        let _ = CURRENT.set(Arc::downgrade(&me));
        {
            let g = mesh.handle().await;
            let h = g.as_ref()?;
            h.on_request(JOIN_KIND, Arc::new(JoinHandler(Arc::clone(&me))));
            h.on_request(SEAT_KIND, Arc::new(SeatHandler(Arc::clone(&me))));
            h.on_request(
                crate::rooms::CONTACT_NODE_KIND,
                Arc::new(crate::rooms::ContactNodeHandler { rooms: me.rooms.clone(), me: mesh.key_id().to_owned() }),
            );
            h.on_request(
                crate::rooms::ADDRESSES_KIND,
                Arc::new(crate::rooms::AddressesHandler { rooms: me.rooms.clone(), me: mesh.key_id().to_owned() }),
            );
            h.on_request(crate::rooms::wake::HANDLES_KIND, Arc::new(crate::rooms::wake::WordHandler { rooms: me.rooms.clone() }));
        }
        tokio::spawn(Arc::clone(&me).pump(events));
        let follow = tokio::spawn(Arc::clone(&me).follow_loop()).abort_handle();
        tokio::spawn(Arc::clone(&me).owed_loop());
        *me.follow_task.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(follow);
        Some(me)
    }

    /// Stop the new device's join, if one runs, and the following of the
    /// person's rooms (before the mesh stops).
    pub fn stop(&self) {
        if let Some(t) = self.follow_task.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take() {
            t.abort();
        }
        if let Some(o) = self.lock().outgoing.as_mut() {
            if let Some(t) = o.task.take() {
                t.abort();
            }
        }
    }

    async fn pump(self: Arc<Self>, mut events: tokio::sync::mpsc::Receiver<PairingEvent>) {
        while let Some(ev) = events.recv().await {
            match ev {
                PairingEvent::Show(c) => {
                    let link = c.link.0;
                    // 0.6 rev 20: where this link goes, so a code shown for a
                    // join this node HOSTS is never taken for its own join.
                    let to = {
                        let g = self.mesh.handle().await;
                        g.as_ref().and_then(|h| {
                            h.peers()
                                .into_iter()
                                .find(|p| p.link.0 == link)
                                .map(|p| (p.destination, p.peer.map(|r| r.to_string())))
                        })
                    };
                    let deny = {
                        let mut g = self.lock();
                        g.sweep();
                        let hosting = g.open();
                        let claimed = g.outgoing.as_mut().filter(|o| !o.progress.terminal()).and_then(|o| {
                            let ours = match o.expect_link {
                                // edge 47: the dialled link can be folded into
                                // a link already up to the same node, so the
                                // code shows on that one; a link that goes to
                                // this join's target node is ours too.
                                Some(l) => l == link || (to.is_some() && code_is_this_joins(&to, o.target_destination, &o.target_node)),
                                None => {
                                    (o.progress.link.is_none() || o.progress.link == Some(link))
                                        && match &to {
                                            // A link edge does not list yet: ours
                                            // only while this node hosts no join.
                                            None => !hosting,
                                            Some(_) => code_is_this_joins(&to, o.target_destination, &o.target_node),
                                        }
                                }
                            };
                            ours.then(|| {
                                o.progress.link = Some(link);
                                o.progress.digits = Some(c.digits.clone());
                                o.progress.words = Some(c.words.iter().map(|w| (*w).to_owned()).collect());
                                if o.progress.state == "dialling" {
                                    o.progress.state = "waiting_for_owner".into();
                                    tracing::info!(link, "add device: this join's pairing code is up (the request left on this link); waiting for the owner");
                                }
                            })
                        });
                        if claimed.is_some() {
                            false
                        } else if g.open() {
                            g.hold(
                                link,
                                Code {
                                    digits: c.digits.clone(),
                                    words: c.words.iter().map(|w| (*w).to_owned()).collect(),
                                    at: Instant::now(),
                                    state: Shown::Held,
                                },
                            );
                            false
                        } else {
                            !g.outgoing_live()
                        }
                    };
                    if deny {
                        // "Add a device" is closed here: nothing is held for an
                        // owner who is not looking.
                        tracing::info!(link, "add-device: a join code shown while add a device is closed; denied");
                        let g = self.mesh.handle().await;
                        if let Some(h) = g.as_ref() {
                            let _ = h.deny_pairing(c.link).await;
                        }
                    }
                }
                PairingEvent::Decided { link, verdict, .. } => {
                    use ciris_edge::mesh::wire::pairing::Verdict;
                    let mut g = self.lock();
                    if let Some(code) = g.codes.get_mut(&link.0) {
                        match verdict {
                            Verdict::Denied if code.state == Shown::Held || code.state == Shown::Confirmed => {
                                code.state = Shown::Denied;
                            }
                            Verdict::Expired if code.state == Shown::Held => code.state = Shown::Expired,
                            _ => {}
                        }
                    }
                    if verdict != Verdict::Confirmed {
                        g.pens.remove(&link.0);
                    }
                }
                // edge 47.0.1: two links to one peer fold into one, and the
                // code, its held request and any decision move with it. The
                // code is the same; `to` names it from now on.
                PairingEvent::Moved { from, to, .. } => {
                    let mut g = self.lock();
                    if let Some(code) = g.codes.remove(&from.0) {
                        // A row on `to` from an earlier, decided join is
                        // replaced by the one that moved there; a row still
                        // in hand on `to` is the same join (edge merges them).
                        let keep_to = g.codes.get(&to.0).is_some_and(|c| {
                            matches!(c.state, Shown::Held | Shown::Confirmed | Shown::AwaitingVoice { .. })
                        });
                        if !keep_to {
                            g.codes.insert(to.0, code);
                        }
                        // CIRISServer#1080: the owner may still decide by the
                        // link they were shown.
                        g.note_moved(from.0, to.0);
                    }
                    if let Some(pen) = g.pens.remove(&from.0) {
                        g.pens.entry(to.0).or_insert(pen);
                    }
                    for a in g.awaiting.values_mut() {
                        if a.link == from.0 {
                            a.link = to.0;
                        }
                    }
                    if let Some(o) = g.outgoing.as_mut() {
                        if o.expect_link == Some(from.0) {
                            o.expect_link = Some(to.0);
                        }
                        if o.progress.link == Some(from.0) {
                            o.progress.link = Some(to.0);
                        }
                    }
                }
                PairingEvent::Gone { link } => {
                    let mut g = self.lock();
                    if let Some(code) = g.codes.get_mut(&link.0) {
                        if code.state == Shown::Held {
                            code.state = Shown::Gone;
                        }
                    }
                    g.pens.remove(&link.0);
                }
            }
        }
    }

    // ── A: the owner's side ──

    /// Open "add a device" for `seconds` (bounded by [`WINDOW_MAX`]).
    pub fn open_window(&self, seconds: Option<u64>) -> Duration {
        let dur = seconds.map(Duration::from_secs).unwrap_or(WINDOW_DEFAULT).min(WINDOW_MAX);
        self.lock().window_until = Some(Instant::now() + dur);
        dur
    }

    /// Close "add a device".
    pub fn close_window(&self) {
        self.lock().window_until = None;
    }

    /// The person's contact code, naming this node with its transport keys:
    /// `(code, qr_payload)`.
    ///
    /// # Errors
    /// Verify's encoder's token.
    pub fn contact_code(&self, person: &str) -> Result<(String, String), &'static str> {
        use ciris_verify_core::edition2::fedcode::{EmbeddedNode, Endpoint, FedCodeE2, Hint};
        let pk = ciris_verify_core::edition2::identity_ref_thumbprint(person).ok_or("person_not_an_identity_ref")?;
        let nk = ciris_verify_core::edition2::identity_ref_thumbprint(self.mesh.key_id()).ok_or("node_not_an_identity_ref")?;
        let hints = match self.mesh.listen() {
            Some(a) if !a.ip().is_unspecified() => vec![Hint::Tcp {
                host: a.ip().to_string(),
                port: a.port(),
            }],
            _ => Vec::new(),
        };
        let code = FedCodeE2::user(
            pk,
            vec![EmbeddedNode {
                kid: nk,
                endpoint: Endpoint {
                    transport_identity: self.mesh.transport_identity(),
                    hints,
                },
            }],
        );
        match (code.encode(), code.encode_qr()) {
            (Ok(c), Ok(q)) => Ok((c, q)),
            (Err(e), _) | (_, Err(e)) => Err(e.token()),
        }
    }

    /// The codes on screen here, newest first.
    pub fn requests(&self) -> (Option<u64>, Vec<serde_json::Value>) {
        let mut g = self.lock();
        g.sweep();
        let left = g
            .window_until
            .map(|w| w.saturating_duration_since(Instant::now()).as_secs());
        let mut rows: Vec<_> = g
            .codes
            .iter()
            .map(|(link, c)| {
                let mut v = serde_json::json!({
                    "link": link,
                    "digits": c.digits,
                    "words": c.words,
                    "shown_secs_ago": c.at.elapsed().as_secs(),
                });
                if let (Some(m), Ok(serde_json::Value::Object(st))) = (v.as_object_mut(), serde_json::to_value(&c.state)) {
                    m.extend(st);
                }
                v
            })
            .collect();
        rows.reverse();
        (left, rows)
    }

    /// The owner confirmed the code on `link`: the person's pen is kept for
    /// the join it releases, and edge releases it.
    ///
    /// # Errors
    /// `add_device.request_unknown` / `add_device.not_waiting`, or edge's
    /// pairing token as detail.
    pub async fn confirm(&self, link: u64, pen: Writer) -> Result<String, (&'static str, String)> {
        // The link the owner named, or the one its code moved to since they
        // were shown it (CIRISServer#1080).
        let (at, digits) = {
            let mut g = self.lock();
            let at = g.current(link);
            let Some(code) = g.codes.get_mut(&at) else {
                return Err(("add_device.request_unknown", format!("no code on link {link}")));
            };
            if code.state != Shown::Held {
                return Err(("add_device.not_waiting", format!("{:?}", code.state)));
            }
            code.state = Shown::Confirmed;
            let d = code.digits.clone();
            // Keyed by the link the join is held on now: the handler reads it
            // by the link the released request names.
            g.pens.insert(at, pen);
            (at, d)
        };
        let g = self.mesh.handle().await;
        let Some(h) = g.as_ref() else {
            return Err(("add_device.no_transport", String::from("the mesh stopped").into()));
        };
        // Edge is asked by the link the owner named first: it follows a moved
        // code to the very join it was shown for, never to a later one from
        // the same key. Only if edge no longer knows that link is it asked by
        // the link the code is on now, where this node's record holds the
        // same join (CIRISServer#1080).
        let decided = match h.confirm_pairing(LinkHandle(link)).await {
            Err(PairingError::UnknownLink) if at != link => h.confirm_pairing(LinkHandle(at)).await,
            other => other,
        };
        if let Err(e) = decided {
            let mut st = self.lock();
            st.pens.remove(&at);
            if let Some(c) = st.codes.get_mut(&at) {
                c.state = Shown::Gone;
            }
            return Err(("add_device.request_unknown", e.token().to_owned()));
        }
        Ok(digits)
    }

    /// The owner denied the code on `link`.
    ///
    /// # Errors
    /// As [`Self::confirm`].
    pub async fn deny(&self, link: u64) -> Result<(), (&'static str, String)> {
        // As in `confirm`: the link the owner named may have moved
        // (CIRISServer#1080).
        let at = {
            let mut g = self.lock();
            let at = g.current(link);
            let Some(code) = g.codes.get_mut(&at) else {
                return Err(("add_device.request_unknown", format!("no code on link {link}")));
            };
            if code.state != Shown::Held {
                return Err(("add_device.not_waiting", format!("{:?}", code.state)));
            }
            code.state = Shown::Denied;
            g.pens.remove(&at);
            at
        };
        let g = self.mesh.handle().await;
        let Some(h) = g.as_ref() else {
            return Err(("add_device.no_transport", String::from("the mesh stopped").into()));
        };
        let decided = match h.deny_pairing(LinkHandle(link)).await {
            Err(PairingError::UnknownLink) if at != link => h.deny_pairing(LinkHandle(at)).await,
            other => other,
        };
        if let Err(e) = decided {
            // Edge holds no join for it any more: nothing can be released by
            // it, and the owner's list stops showing it (as a failed confirm
            // does), rather than showing a request nobody can decide.
            if let Some(c) = self.lock().codes.get_mut(&at) {
                c.state = Shown::Gone;
            }
            return Err(("add_device.request_unknown", e.token().to_owned()));
        }
        Ok(())
    }

    fn set_code(&self, link: u64, state: Shown) {
        if let Some(c) = self.lock().codes.get_mut(&link) {
            c.state = state;
        }
    }

    async fn on_join(&self, req: IncomingRequest) -> (Status, Vec<u8>) {
        let link = req.link.0;
        let Some(pen) = self.lock().pens.remove(&link) else {
            return said("add_device.not_confirmed_here", format!("link {link}"));
        };
        let Ok(p) = cde::decode(&req.payload) else {
            self.set_code(link, Shown::Failed { reason_id: "add_device.malformed_body".into(), detail: "payload".into() });
            return said("add_device.malformed_body", String::from("the join payload does not decode"));
        };
        let (Some(person), Some(record), Some(binding)) = (text_of(&p, "person"), bytes_of(&p, "record"), bytes_of(&p, "binding")) else {
            self.set_code(link, Shown::Failed { reason_id: "add_device.malformed_body".into(), detail: "members".into() });
            return said("add_device.malformed_body", String::from("the join payload lacks person, record or binding"));
        };
        let class = text_of(&p, "device_class").unwrap_or_else(|| crate::rooms::DEVICE_CLASS.to_owned());
        if person != pen.iss() {
            self.set_code(link, Shown::Failed { reason_id: "add_device.not_this_person".into(), detail: person.clone() });
            return said("add_device.not_this_person", format!("{person} is not {}", pen.iss()));
        }
        if !DEVICE_CLASSES.contains(&class.as_str()) {
            return said("add_device.device_class_unknown", class);
        }
        // The device this record is for: one join from it at a time.
        let device = rows_device(&record);
        if let Some(d) = &device {
            let mut g = self.lock();
            g.sweep();
            if let Some(a) = g.awaiting.get_mut(d) {
                // CIRISServer#1029, #996: the same device asks again from the
                // same node, and the owner confirmed this request too. Its
                // first answer was lost on the way (the device moved links,
                // or its wait ran out), so it never sent its voice: the same
                // seat is answered again, nothing new is written. A device
                // key is minted once per person, so refusing here refused
                // every retry until AWAIT_TTL ran out.
                if a.sender == req.sender_key_id && a.person == person {
                    a.link = link;
                    a.at = Instant::now();
                    // The record the statement was made against goes with
                    // the person's rows the device is carried, so the device
                    // holds it before the statement, as A does. A device
                    // that already holds it puts it again, which changes
                    // nothing; one on an earlier release reads it the same.
                    if !a.carry.contains(&a.record) {
                        a.carry.push(a.record.clone());
                    }
                    let answer = cde::encode(&crate::rooms::map(vec![
                        ("v", Value::Uint(PAYLOAD_V)),
                        ("device", s(d)),
                        ("row", b(&a.row.0)),
                        ("occurrence", b(&a.statement)),
                        ("carry_count", Value::Uint(a.carry.len() as u64)),
                    ]));
                    if let Some(c) = g.codes.get_mut(&link) {
                        c.state = Shown::AwaitingVoice { device_key_id: d.clone() };
                    }
                    tracing::info!(device = %d, link, "add-device: a confirmed second join of a device whose seat waits for its voice; the same seat is answered again");
                    return (Status::Ok, answer);
                }
                return said("add_device.join_pending", d.clone());
            }
        }
        match self.rooms.seat_device(&pen, &record, &binding, &class).await {
            Ok(seat) => {
                // 0.7.8: before the new node is the person's: this device is
                // the older one and waits for no chats from it.
                self.rooms.lets_another_join(&person).await;
                // 0.6 rev 20: the new device's NODE is the person's too (0.5
                // claimed it through `setup/root` during add-device): the
                // person's statement of the owner binding of the sending node,
                // signed with the pen the owner confirmed with. The new device
                // asks for it once it holds the person's rows.
                let scopes: Vec<String> =
                    crate::auth::ownership::OWNER_BINDING_INFRA_SCOPES.iter().map(|s| (*s).to_owned()).collect();
                let bound_at = |scope: &'static str| {
                    let (engine, scopes, pen, node) = (&self.rooms.engine, &scopes, &pen, &req.sender_key_id);
                    async move {
                        // Another key of the person than their first: the device
                        // that is left where the first one is lost.
                        if ciris_verify_core::edition2::identity_ref(&pen.pen.kid) != pen.iss() {
                            return crate::auth::ownership::owner_binding_by(engine, pen, node, scopes, scope).await.map_err(|e| e.to_string());
                        }
                        crate::auth::ownership::build_signed_owner_binding(engine, pen.signer(), node, scopes, scope)
                            .await
                            .map_err(|e| e.to_string())
                            .and_then(|b| hex::decode(&b.statement_hex).map_err(|e| e.to_string()))
                    }
                };
                let owner_binding = match (bound_at("self").await, bound_at("federation").await) {
                    (Ok(private), Ok(public)) => Ok(NodeBindings { private, public }),
                    (Err(e), _) | (_, Err(e)) => Err(e),
                };
                if let Err(e) = &owner_binding {
                    tracing::warn!(node = %req.sender_key_id, error = %e, "add-device: the owner binding of the new node was not made");
                }
                let answer = cde::encode(&crate::rooms::map(vec![
                    ("v", Value::Uint(PAYLOAD_V)),
                    ("device", s(&seat.device)),
                    ("row", b(&seat.row.0)),
                    ("occurrence", b(&seat.statement)),
                    ("carry_count", Value::Uint(seat.carry.len() as u64)),
                ]));
                {
                    let mut g = self.lock();
                    g.awaiting.insert(
                        seat.device.clone(),
                        Awaiting {
                            row: seat.row.clone(),
                            statement: seat.statement.clone(),
                            record: record.clone(),
                            sender: req.sender_key_id.clone(),
                            person,
                            link,
                            carry: seat.carry,
                            owner_binding,
                            at: Instant::now(),
                        },
                    );
                    if let Some(c) = g.codes.get_mut(&link) {
                        c.state = Shown::AwaitingVoice { device_key_id: seat.device.clone() };
                    }
                }
                (Status::Ok, answer)
            }
            Err(r) => {
                self.set_code(link, Shown::Failed { reason_id: r.reason.into(), detail: r.detail.clone() });
                said(seat_reason(r.reason), r.detail)
            }
        }
    }

    async fn on_seat(&self, req: IncomingRequest) -> (Status, Vec<u8>) {
        let Ok(p) = cde::decode(&req.payload) else {
            return said("add_device.malformed_body", String::from("the seat payload does not decode"));
        };
        let (Some(op), Some(device)) = (text_of(&p, "op"), text_of(&p, "device")) else {
            return said("add_device.malformed_body", String::from("the seat payload lacks op or device"));
        };
        let awaited = {
            let mut g = self.lock();
            g.sweep();
            match g.awaiting.get(&device) {
                Some(a) if a.sender == req.sender_key_id => {
                    Some((a.row.clone(), a.person.clone(), a.link, a.carry.clone(), a.owner_binding.clone()))
                }
                _ => None,
            }
        };
        let Some((row, person, link, carry, owner_binding)) = awaited else {
            // Outside a join: a node this node's own person owns asks for the
            // person's rooms at any time (CIRISServer#976).
            return self.on_own_node(&op, &device, &p, &req.sender_key_id).await;
        };
        match op.as_str() {
            "voice" => {
                let Some(voice) = bytes_of(&p, "voice") else {
                    return said("add_device.malformed_body", String::from("no voice"));
                };
                if let Err(r) = self.rooms.put_device_voice(&row, &device, &voice).await {
                    self.set_code(link, Shown::Failed { reason_id: r.reason.into(), detail: r.detail.clone() });
                    return said(seat_reason(r.reason), r.detail);
                }
                let seated = self.rooms.device_seated(&person, &device).await.unwrap_or(false);
                if seated {
                    self.set_code(link, Shown::Seated { device_key_id: device.clone() });
                    tracing::info!(person = %person, device = %device, "add-device: SEATED — the device is a live device of the person");
                }
                // The person's rows, as many as fit; the rest by index.
                let mut first = Vec::new();
                let mut used = 0usize;
                for st in &carry {
                    if used + st.len() > ANSWER_BUDGET {
                        break;
                    }
                    used += st.len();
                    first.push(b(st));
                }
                (
                    Status::Ok,
                    cde::encode(&crate::rooms::map(vec![
                        ("seated", Value::Bool(seated)),
                        ("carry_count", Value::Uint(carry.len() as u64)),
                        ("carry", Value::Array(first)),
                    ])),
                )
            }
            "carry" => {
                let i = p.get_text("index").and_then(Value::as_u64).unwrap_or(u64::MAX);
                match usize::try_from(i).ok().and_then(|i| carry.get(i)) {
                    Some(st) => (Status::Ok, cde::encode(&crate::rooms::map(vec![("statement", b(st))]))),
                    None => said("add_device.malformed_body", format!("no carried row {i}")),
                }
            }
            "rooms" | "room_key" | "room_key_done" => self.room_op(&op, &person, &device, &p).await,
            // The device a join is still awaited for is the person's node
            // too: its word that its rooms changed is taken the same way.
            "rooms_changed" | "address_contact" | "end_contact" | "occurrence_for" | "binding_for" | "invites" | "invite_part" | "invite_claim" | "voice_proof" => self.on_own_node(&op, &device, &p, &req.sender_key_id).await,
            // 0.6 rev 20: the owner binding of the new device's node.
            "owner_binding" => match owner_binding {
                // A device from before 0.7.10 does not ask for the private one:
                // it takes one statement, and could not announce itself later.
                Ok(st) if p.get_text("private_first").is_some() => (
                    Status::Ok,
                    owner_binding_answer(&st.private, &st.public, &person),
                ),
                Ok(st) => (
                    Status::Ok,
                    cde::encode(&crate::rooms::map(vec![("statement", b(&st.public)), ("person", s(&person))])),
                ),
                Err(e) => said("add_device.owner_binding_unavailable", e),
            },
            // Both nodes may be private, and a private binding goes only to a
            // node that is known to be the person's: each would wait for the
            // other's. So they are handed over here, one by one.
            "node_rows" => match self.own_node_rows().await {
                Ok(rows) => {
                    let i = p.get_text("index").and_then(Value::as_u64).and_then(|i| usize::try_from(i).ok()).unwrap_or(usize::MAX);
                    let mut m = vec![("count", Value::Uint(rows.len() as u64))];
                    if let Some(st) = rows.get(i) {
                        m.push(("statement", b(st)));
                    }
                    (Status::Ok, cde::encode(&crate::rooms::map(m)))
                }
                Err(e) => said("add_device.owner_binding_unavailable", e),
            },
            "node_row" => self.on_node_row(&p, &req.sender_key_id, &person).await,
            other => said("add_device.malformed_body", format!("unknown op {other}")),
        }
    }

    /// [`node_rows`] of this node.
    async fn own_node_rows(&self) -> Result<Vec<Vec<u8>>, String> {
        let engine = &self.rooms.engine;
        let me = engine.local_derived_key_id().await.map_err(|e| format!("this node's key id: {e}"))?;
        let person = crate::auth::ownership::node_owner(engine, &me).await?.ok_or("this node has no owner")?;
        node_rows(engine, &me, &person).await
    }

    /// Ask the seat door of another node of the person. It answers one request at
    /// a time: `Busy` while the previous one is still in hand is a wait, not a
    /// refusal.
    async fn ask_own_node(&self, destination: [u8; 16], node_kid: &[u8; 32], p: &Value) -> Result<(Status, Vec<u8>), String> {
        let body = cde::encode(p);
        let mut tries = 0;
        loop {
            let g = self.mesh.handle().await;
            let out = match g.as_ref() {
                Some(h) => h.request(destination, node_kid, SEAT_KIND, body.clone(), SEAT_TIMEOUT).await.map_err(|e| format!("{e:?}")),
                None => return Err(String::from("the mesh stopped")),
            };
            drop(g);
            match out {
                Ok((Status::Busy, _)) if tries < 20 => {
                    tries += 1;
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
                other => return other,
            }
        }
    }

    /// B, once its node is the person's: take the other node's owner binding and
    /// give it this one's. The join stands without it; the giving is made up for
    /// later ([`Self::seat_in_rooms_at`]).
    async fn exchange_node_rows(&self, target: &Target, device: &str) {
        let other = ciris_verify_core::edition2::identity_ref(&target.node_kid);
        let (mut taken, mut i, mut count) = (0usize, 0u64, 1u64);
        while i < count.min(NODE_ROWS_MAX) {
            let question = crate::rooms::map(vec![("op", s("node_rows")), ("device", s(device)), ("index", Value::Uint(i))]);
            i += 1;
            let Ok((Status::Ok, body)) = self.ask_own_node(target.destination, &target.node_kid, &question).await else {
                // From before 0.7.10: it does not know the question, and gave a
                // public binding, by which it learns of this node over the mesh.
                tracing::info!(node = %other, "add-device: the other node gave no statement of its owner");
                break;
            };
            let Ok(v) = cde::decode(&body) else { break };
            count = v.get_text("count").and_then(Value::as_u64).unwrap_or(0);
            let Some(st) = bytes_of(&v, "statement").filter(|st| is_node_row(st, &other, &target.person)) else { continue };
            match self.rooms.take_node_row(&st).await {
                Ok(()) => taken += 1,
                Err(r) => tracing::warn!(node = %other, reason = r.reason, detail = %r.detail, "add-device: a statement of the other node's owner was not kept"),
            }
        }
        let given = self.give_node_rows(target.destination, &target.node_kid, device).await;
        tracing::info!(node = %other, taken, given, "add-device: the two nodes told each other that they are the person's");
    }

    /// Hand another node of the person what says that this one is theirs too.
    async fn give_node_rows(&self, destination: [u8; 16], node_kid: &[u8; 32], device: &str) -> usize {
        let own = match self.own_node_rows().await {
            Ok(rows) => rows,
            Err(e) => {
                tracing::warn!(error = %e, "add-device: this node's owner binding could not be read to hand it over");
                return 0;
            }
        };
        let mut given = 0;
        for st in &own {
            let row = crate::rooms::map(vec![("op", s("node_row")), ("device", s(device)), ("statement", b(st))]);
            match self.ask_own_node(destination, node_kid, &row).await {
                Ok((Status::Ok, _)) => given += 1,
                other => tracing::info!(answer = ?other.map(|a| a.0), "add-device: the other node did not take a statement of this node's owner"),
            }
        }
        given
    }

    /// A node says that it is this person's. The door reads the signatures; what
    /// is about another node, or by somebody else, is not looked at.
    async fn on_node_row(&self, p: &Value, sender: &str, person: &str) -> (Status, Vec<u8>) {
        let Some(st) = bytes_of(p, "statement").filter(|st| is_node_row(st, sender, person)) else {
            return said("add_device.malformed_body", String::from("not a statement that the sender's node is the person's"));
        };
        match self.rooms.take_node_row(&st).await {
            Ok(()) => (Status::Ok, cde::encode(&crate::rooms::map(vec![]))),
            Err(r) => said(seat_reason(r.reason), r.detail),
        }
    }

    /// The person's rooms, and a device's own key in one of them: asked by a
    /// joining device ([`Self::on_seat`]) and by any node of the person later
    /// ([`Self::on_own_node`]).
    async fn room_op(&self, op: &str, person: &str, device: &str, p: &Value) -> (Status, Vec<u8>) {
        match op {
            // CIRISServer#949: the person's rooms, device to device (never a
            // signed list), and the placement of the new device's own room
            // key in the person's voice in one of them.
            "rooms" => match self.rooms.person_room_voices(person).await {
                Ok(list) => (
                    Status::Ok,
                    cde::encode(&crate::rooms::map(vec![
                        ("name", s(&self.rooms.own_name(person).await.map(|(n, _)| n).unwrap_or_default())),
                        // 0.7.8: whether this node is a device of the person's
                        // that takes part in rooms. A server they own is asked
                        // like any other node of theirs and knows of none.
                        ("speaks", Value::Bool(self.person_pen_here(person).await.is_some())),
                        (
                        "rooms",
                        Value::Array(
                            {
                                // With who a pair room is with: that fact
                                // is this device's own record, and the
                                // person's other device titles the room
                                // by it (client dial 12-12: a pair chat
                                // started on one device read as a group
                                // named "chat" on the other).
                                let mut rows = Vec::with_capacity(list.len());
                                // (The person's name rides the same answer,
                                // below: a device added later has no room
                                // in common to read it from until one of
                                // the person's rooms seats it.)
                                for (g, v) in &list {
                                    let mut m = vec![("group", s(g)), ("voice", s(v))];
                                    if let Some(other) = self.rooms.pair_of_room(g).await {
                                        // 0.7.8: and whether both sit in it, so that
                                        // a device whose rows are on their way opens
                                        // nothing else with that person meanwhile.
                                        let both = self.rooms.pair_of(person, g).await.ok().flatten().is_some_and(|p| {
                                            p.rooms.iter().any(|r| r.facts.id == *g && r.facts.usable())
                                        });
                                        m.push(("pair_with", s(&other)));
                                        m.push(("both", Value::Bool(both)));
                                    }
                                    rows.push(crate::rooms::map(m));
                                }
                                rows
                            },
                        ),
                        ),
                    ])),
                ),
                Err(r) => said(seat_reason(r.reason), r.detail),
            },
            // The rows that prove this node's room key in a room, one per
            // answer (a composite-signed statement is several KB).
            "voice_proof" => {
                let (Some(group), Some(index)) = (text_of(p, "group"), p.get_text("index").and_then(Value::as_u64)) else {
                    return said("add_device.malformed_body", String::from("voice_proof lacks group or index"));
                };
                let proofs = self.rooms.voice_proofs(&group).await;
                let mut m = vec![("count", Value::Uint(proofs.len() as u64))];
                if let Some(st) = proofs.get(index as usize) {
                    m.push(("statement", b(st)));
                }
                (Status::Ok, cde::encode(&crate::rooms::map(m)))
            }
            "room_key" => {
                let (Some(group), Some(record)) = (text_of(p, "group"), bytes_of(p, "record")) else {
                    return said("add_device.malformed_body", String::from("room_key lacks group or record"));
                };
                match self.rooms.place_device_room_key(&group, &record).await {
                    Ok(st) => (Status::Ok, cde::encode(&crate::rooms::map(vec![("statement", b(&st))]))),
                    Err(r) => said(seat_reason(r.reason), r.detail),
                }
            }
            "room_key_done" => {
                let sts: Vec<Vec<u8>> = match p.get_text("statements") {
                    Some(Value::Array(a)) => a.iter().filter_map(Value::as_bytes).map(<[u8]>::to_vec).collect(),
                    _ => Vec::new(),
                };
                let n = self.rooms.admit_device_room_key(&sts).await;
                tracing::info!(person = %person, device = %device, admitted = n, of = sts.len(),
                    "add-device: a later device's room key statements are held here");
                // The device's key is now in the room: the room mail pass
                // grants it the room's epoch keys. Run it now, not at its
                // next idle poll (up to 30 s, during which the device holds
                // the room's rows and opens none: CIRISServer#976).
                crate::room_mail::poke();
                (Status::Ok, cde::encode(&crate::rooms::map(vec![("admitted", Value::Uint(n as u64))])))
            }
            other => said("add_device.malformed_body", format!("unknown op {other}")),
        }
    }

    /// This node, and the person who owns it.
    async fn own_person(&self) -> Option<(String, String)> {
        // The key this node's mesh runs as, which is the node's wire identity
        // (`compose`): asked of the mesh, so that two nodes in one process each
        // know themselves.
        let me = self.mesh.key_id().to_owned();
        let person = crate::auth::ownership::node_owner(&self.rooms.engine, &me).await.ok().flatten()?;
        Some((me, person))
    }

    /// The nodes this node's person owns, other than this one.
    async fn own_other_nodes(&self) -> Option<(String, Vec<String>)> {
        let (me, person) = self.own_person().await?;
        let dir = self.rooms.engine.federation_directory();
        let mut nodes = crate::auth::ownership::nodes_owned_by(dir.as_ref(), &person).await.unwrap_or_default();
        nodes.retain(|n| *n != me);
        Some((person, nodes))
    }

    /// The home's seed directory, once the routes are built.
    pub fn set_seed_dir(&self, dir: std::path::PathBuf) {
        let _ = self.seed_dir.set(dir);
    }

    /// Another node of the person, which holds no key of the person (a
    /// device joined by the code), added a contact: address the person's
    /// rows to that contact HERE, with the person's own pen (field 12-11:
    /// rows a joined device signs with its device key are refused, CC 6.1.9,
    /// so the contact's node fetched no device of the person and its
    /// invitation answered 409 membership.invitee_has_no_binding_key).
    async fn address_for_own_node(&self, person: &str, p: &Value) -> (Status, Vec<u8>) {
        let Some(contact) = text_of(p, "contact") else {
            return said("add_device.malformed_body", String::from("address_contact lacks contact"));
        };
        let code = text_of(p, "code");
        let Some(seed_dir) = self.seed_dir.get().cloned() else {
            return said("add_device.owner_binding_unavailable", String::from("this node's seed directory is not set"));
        };
        let capsule = match crate::owner_signer_capsule::for_owned_node_in(&self.rooms.engine, self.mesh.key_id(), seed_dir).await {
            Ok(c) => c,
            Err(e) => return said("add_device.owner_binding_unavailable", format!("the person's pen is not open here: {e}")),
        };
        let pen = match crate::rooms::Writer::of(capsule.local_signer_arc()).await {
            Ok(w) if w.iss() == person => w,
            Ok(w) => return said("add_device.owner_binding_unavailable", format!("the pen here speaks for {}, not {person}", w.iss())),
            Err(e) => return said("add_device.owner_binding_unavailable", e.to_string()),
        };
        if let Err(r) = self.rooms.address_to_contact(&pen, &contact, code.as_deref()).await {
            return said(seat_reason(r.reason), r.detail);
        }
        // The asking device's own occurrence, addressed to the contact: the
        // person's voice here, the device's voice there (CC 3.3.6). Mail the
        // contact seals to the person can then open on that device too.
        let device = text_of(p, "device").unwrap_or_default();
        let mut answer = vec![("addressed", Value::Bool(true))];
        if !device.is_empty() && device != person {
            match self.rooms.addressed_occurrence_for(&pen, &device, &contact).await {
                Ok(st) => answer.push(("occurrence", b(&st))),
                Err(r) => tracing::warn!(device = %device, contact = %contact, refusal = %r,
                    "add-device: the asking device's occurrence was not addressed to the contact"),
            }
        }

        tracing::info!(person = %person, contact = %contact,
            "add-device: the person's rows are addressed to a contact another node of theirs added");
        (Status::Ok, cde::encode(&crate::rooms::map(answer)))
    }

    /// The person's own pen on this node, when it opens here (never a
    /// device key: a joined device answers `None`).
    async fn person_pen_here(&self, person: &str) -> Option<crate::rooms::Writer> {
        if let Some(seed_dir) = self.seed_dir.get().cloned() {
            if let Ok(capsule) =
                crate::owner_signer_capsule::for_owned_node_in(&self.rooms.engine, self.mesh.key_id(), seed_dir).await
            {
                if let Ok(w) = crate::rooms::Writer::of(capsule.local_signer_arc()).await {
                    if w.iss() == person {
                        return Some(w);
                    }
                }
            }
        }
        // A device joined by the code holds no copy of the person's key, but
        // its own device key is on the person's self roster and signs AS the
        // person (`iss` the person, `kid` the device key), as the room-mail
        // loop's pen does on such a device (CIRISServer#951). Without this the
        // device could sign nothing for its person and asked the person's
        // other node for every binding; with that node away it stayed
        // unaddressed to the person's contacts, and they never linked directly
        // (CIRISServer#1040, field 12-19).
        self.rooms.seated_device_pen(person).await.ok().flatten()
    }

    /// Another node of the person (a device joined by the code) owes its
    /// occurrence to a contact the person added before it joined: sign the
    /// person's voice over it here; that node adds its own (CC 3.3.6).
    async fn occurrence_for_own_node(&self, person: &str, p: &Value) -> (Status, Vec<u8>) {
        let (Some(device), Some(contact)) = (text_of(p, "device"), text_of(p, "contact")) else {
            return said("add_device.malformed_body", String::from("occurrence_for lacks device or contact"));
        };
        let Some(pen) = self.person_pen_here(person).await else {
            return said("add_device.owner_binding_unavailable", String::from("the person's pen is not open here"));
        };
        match self.rooms.addressed_occurrence_for(&pen, &device, &contact).await {
            Ok(st) => (Status::Ok, cde::encode(&crate::rooms::map(vec![("occurrence", b(&st))]))),
            Err(r) => said(seat_reason(r.reason), r.detail),
        }
    }

    /// The asking NODE's owner binding, addressed to the contact, the
    /// person's voice signed here: the contact's node serves the person's
    /// rows only to nodes it reads as theirs (client dial 12-11, the joined
    /// device's own invitation). Its own op: one answer carries one signed
    /// statement (edge refuses a larger one, `answer_too_large`).
    async fn binding_for_own_node(&self, person: &str, p: &Value) -> (Status, Vec<u8>) {
        let (Some(node), Some(contact)) = (text_of(p, "node"), text_of(p, "contact")) else {
            return said("add_device.malformed_body", String::from("binding_for lacks node or contact"));
        };
        let code = text_of(p, "code");
        let Some(pen) = self.person_pen_here(person).await else {
            return said("add_device.owner_binding_unavailable", String::from("the person's pen is not open here"));
        };
        match self.rooms.addressed_binding_for(&pen, &node, &contact, code.as_deref()).await {
            Ok(st) => (Status::Ok, cde::encode(&crate::rooms::map(vec![("binding", b(&st))]))),
            Err(r) => said(seat_reason(r.reason), r.detail),
        }
    }

    /// **One catch-up pass** (persist `owed_by`, CIRISServer#985; Eric
    /// 12-11: "what is needed to get a node caught up is a function of the
    /// current rows"). What the person owes is read from the rows; this node
    /// does the duties it can sign or seal: its own device's occurrence for
    /// a contact (both voices here when it holds the person's pen, else the
    /// person's voice asked of their other node), and an invitation its
    /// voices sent, sealed again to an invitee's device that came later.
    /// Answers (done, owed, waiting).
    pub async fn owed_pass(&self) -> (usize, usize, usize) {
        // Room keys owed to keys seated since they were granted (persist
        // 62.8.0 lists these in owed_by as EpochGrant; until then, the
        // sweep). FIRST and whatever else this pass reads: the sweep sat
        // behind `owed_by`, and a node whose owed reading did not answer
        // never ran it (harness 12-12: a later device's key waited three
        // minutes for its voice's room key).
        //
        // 0.7.7: only when a row arrived that names one of the rooms, somebody
        // in one or a contact (a stranger's: within half a minute), and every
        // five minutes when nothing arrived. Every
        // pass read every room again for every key held in it, once each 20
        // seconds for as long as the node ran.
        let known: std::collections::BTreeSet<String> =
            ciris_persist::federation::edition2::contact::list_dial_hints(self.rooms.engine.federation_directory().as_ref())
                .await
                .unwrap_or_default()
                .into_iter()
                .flat_map(|h| h.identity.into_iter().chain([h.node]))
                .collect();
        if self.rooms.calls_for_a_look(&mut *self.arrivals.lock().await, &known).await {
            self.rooms.catch_up_room_keys().await;
        }
        let Some((_, person)) = self.own_person().await else { return (0, 0, 0) };
        // While another device of the person's asks to take this one off, and
        // after it did, nothing is signed here that nobody pressed for.
        if let Some(why) = self.rooms.quiet_now(&person, None).await {
            tracing::debug!(why = %why, "catch-up: nothing is signed by itself now");
            return (0, 0, 0);
        }
        // First: a contact the person ended is dropped here (CIRISServer#956),
        // so the contact pass below does not address it again.
        let contacts = self.accepted_contacts(&person).await;
        // Before what is owed is read: the binding this writes is what makes
        // this device's occurrence for that contact a duty.
        let passed = self.take_held_invitations(&person).await + self.address_owed_contacts(&person).await;
        let my_device = self.rooms.own_device_key(&person).await.ok().flatten();
        let voices = self.rooms.inviting_voices().await.unwrap_or_default();
        let dir = self.rooms.engine.federation_directory();
        // Persist reads it from the held rows alone, so it is read again only
        // when one changed, or a contact or a voice of ours did.
        let of = format!("{person} {voices:?} {contacts:?}");
        let read = async { ciris_persist::ask::owed::owed_by(dir.as_ref(), &person, &voices, &contacts).await.map(Arc::new) };
        let reading = match self.owes.get(dir.as_ref(), &of, read).await {
            Ok(r) => r,
            Err(e) => {
                tracing::info!(error = %e, "catch-up: what this person owes could not be read this pass");
                return (passed, 0, 0);
            }
        };
        let (owed, waiting) = (reading.owed.len(), reading.waiting.len());
        let mut done = 0;
        let mut pen: Option<Option<crate::rooms::Writer>> = None;
        for o in &reading.owed {
            match &o.act {
                ciris_persist::ask::owed::OwedAct::AddressedOccurrence { device, contact, .. } => {
                    if my_device.as_deref() != Some(device.as_str()) {
                        continue; // that device's own node does it
                    }
                    if pen.is_none() {
                        pen = Some(self.person_pen_here(&person).await);
                    }
                    let r = match pen.as_ref().and_then(Option::as_ref) {
                        Some(w) => self.rooms.address_own_occurrence(w, contact).await.map_err(|e| e.to_string()),
                        None => self.occurrence_via_own_node(&person, device, contact).await,
                    };
                    match r {
                        Ok(()) => done += 1,
                        Err(e) => tracing::info!(contact = %contact, error = %e, "catch-up: this device's occurrence for a contact waits"),
                    }
                }
                ciris_persist::ask::owed::OwedAct::InvitationSeal { proposal, invitee, device } => {
                    if !voices.contains(&o.signer) && o.signer != person {
                        continue;
                    }
                    match self.rooms.reseal_invitation(proposal, invitee, device).await {
                        Ok(true) => done += 1,
                        Ok(false) => {}
                        Err(r) => tracing::info!(invitee = %invitee, refusal = %r, "catch-up: an invitation for a later device waits"),
                    }
                }
                ciris_persist::ask::owed::OwedAct::AddressedBinding { node, contact, .. } => {
                    // Done by `address_owed_contacts` above, in this same
                    // pass and with its own back-off, for this node; another
                    // node of the person does its own. Not signed twice.
                    tracing::debug!(node = %node, contact = %contact, "catch-up: an owner binding to a contact is owed (addressed by the contact pass)");
                }
                // Both are done, and not here: each device takes its own key in the
                // person's rooms ([`Self::follow_person_rooms`]), and the keys of a
                // room are handed on at the start of this pass.
                other @ (ciris_persist::ask::owed::OwedAct::RoomSeat { .. } | ciris_persist::ask::owed::OwedAct::EpochGrant { .. }) => {
                    tracing::debug!(duty = owed_act_name(other), "catch-up: owed, and done by another pass");
                }
                other => {
                    // A duty this catch-up does not do (persist adds new
                    // ones): named, so a duty left undone is seen.
                    tracing::warn!(duty = owed_act_name(other), "catch-up: an owed duty this node does not know");
                }
            }
        }
        done += passed;
        if done > 0 {
            tracing::info!(person = %person, done, owed, waiting, "catch-up: owed duties done");
        }
        (done, owed, waiting)
    }

    /// **The contacts the person accepted, with the instant each was
    /// accepted**, as persist's `owed_by` takes them (persist 63.1, CC
    /// 5.4.6, CIRISServer#1020): an acceptance is no signed row, so the
    /// caller states it. A contact is accepted here when its dial hints are
    /// recorded (the contact add, by code or fed ID, or its adoption from the
    /// person's rows) and the person has not removed it.
    ///
    /// The instant is this device's record of its LATEST acceptance of the
    /// contact (`RoomsHost::contact_accepted_at`), never the dial hint's
    /// `recorded_at_ms`: that is when the hint record was last written, and
    /// edge writes it again at every dial by the code (CIRISServer#1086).
    /// Persist compares the instant with the instant an end of a binding to
    /// the contact was stated, so it must not move with dials. A contact held
    /// from before the record existed is recorded once, at this first read,
    /// with its hint's current record time.
    ///
    /// A contact the person ended after this device accepted it (CC 2.6.8:
    /// withdrawing the binding ends the contact on every node of the
    /// person, CIRISServer#956) is dropped here and left out. Hints that
    /// can't be read give an empty list, which per persist owes no binding
    /// this pass (the other duties are still read).
    async fn accepted_contacts(&self, person: &str) -> Vec<(String, u64)> {
        use ciris_persist::federation::edition2::contact::list_dial_hints;
        let dir = self.rooms.engine.federation_directory();
        let hints = match list_dial_hints(dir.as_ref()).await {
            Ok(h) => h,
            Err(e) => {
                tracing::debug!(error = %e, "catch-up: the contacts' dial hints are not read yet; no owner binding is owed this pass");
                return Vec::new();
            }
        };
        // Per contact, its hints' earliest record time: only the one-time
        // record of a contact held from before 0.7.7 reads it.
        let mut held: BTreeMap<String, u64> = BTreeMap::new();
        for h in &hints {
            let Some(contact) = h.identity.as_deref() else { continue };
            if contact == person {
                continue;
            }
            let at = u64::try_from(h.recorded_at_ms).unwrap_or(0);
            held.entry(contact.to_owned()).and_modify(|t| *t = (*t).min(at)).or_insert(at);
        }
        if held.is_empty() {
            return Vec::new();
        }
        // Unread, nothing is dropped this pass. Read in part (persist names
        // rows it waited on), the ends it has are acted on and the rest is
        // looked at again on the next pass.
        let ends = match self.rooms.contact_ends(person).await {
            Ok(e) => e.latest,
            Err(e) => {
                tracing::debug!(error = %e, "catch-up: the ends of the person's contacts are not read yet");
                BTreeMap::new()
            }
        };
        let mut out = Vec::with_capacity(held.len());
        for (contact, held_since) in held {
            if self.rooms.contact_removed(person, &contact).await.unwrap_or(true) {
                continue;
            }
            let accepted = match self.rooms.contact_accepted_at(person, &contact, held_since).await {
                Ok(at) => at,
                Err(e) => {
                    tracing::debug!(contact = %contact, error = %e, "catch-up: when a contact was accepted is not read yet");
                    continue;
                }
            };
            if let Some(ended) = contact_ended_after(&ends, &contact, accepted) {
                let nodes = self.rooms.drop_ended_contact(person, &contact).await;
                crate::contact_trace::contact(crate::contact_trace::REMOVED, person, &contact, &format!("ended_by_person nodes={nodes:?}"));
                tracing::info!(contact = %contact, ended_at_ms = ended, accepted_at_ms = accepted, nodes = ?nodes,
                    "catch-up: the person ended this contact after this device accepted it, so it is dropped here too (CC 2.6.8)");
                continue;
            }
            out.push((contact, accepted));
        }
        out
    }

    /// **Every contact learns that this device is the person's**
    /// (CIRISEdge#1149). The contact's node shows its address to, and serves,
    /// only nodes it reads as the person's, and it reads this one so by its
    /// owner binding addressed to that contact. Adding a contact asked the
    /// person's other device for that binding once: with the other device
    /// away nothing asked again, and a contact added before this device
    /// joined was never asked about, so the pair stayed on the relay for
    /// good. `owed_by` cannot name it: no row states the contact for this
    /// node. Answers how many were addressed now.
    async fn address_owed_contacts(&self, person: &str) -> usize {
        use ciris_persist::federation::edition2::contact::list_dial_hints;
        let me = self.mesh.key_id().to_owned();
        let dir = self.rooms.engine.federation_directory();
        let Ok(hints) = list_dial_hints(dir.as_ref()).await else { return 0 };
        // The rows decide. Unread, nothing is asked: an ask signs new rows.
        let stated = match crate::shared_read::contacts_of(dir.as_ref(), person).await {
            Ok(c) => c.iter().filter(|c| c.node == me).map(|c| c.contact.clone()).collect(),
            Err(e) => {
                tracing::debug!(error = %e, "catch-up: the person's contacts are not read yet");
                return 0;
            }
        };
        let mut owed = contacts_unaddressed(&hints, &stated, person, &contacts_settling(Instant::now()));
        // An accepted contact with no binding of this node addressed to it is
        // refused a direct link by this node (persist `may_show_address`):
        // said once when that starts and once when it ends.
        {
            let now: std::collections::BTreeSet<String> = owed.iter().map(|(c, _)| c.clone()).collect();
            let mut last = UNADDRESSED
                .get_or_init(|| Mutex::new(std::collections::BTreeSet::new()))
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let (came, went) = unaddressed_changes(&mut last, now);
            for c in came {
                tracing::warn!(contact = %c,
                    "catch-up: an accepted contact has no owner binding of this device addressed to it, so this device refuses its direct-link requests until it has one");
            }
            for c in went {
                tracing::info!(contact = %c, "catch-up: an accepted contact no longer lacks this device's addressed owner binding");
            }
        }
        {
            let mut asks = self.contact_asks.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            asks.retain(|c, _| owed.iter().any(|(o, _)| o == c));
            let now = Instant::now();
            owed.retain(|(c, _)| asks.get(c).is_none_or(|(next, _)| *next <= now));
        }
        if owed.is_empty() {
            return 0;
        }
        let pen = self.person_pen_here(person).await;
        if pen.is_none() {
            // Nobody to ask: not counted as an ask, so it is tried as soon as
            // the other device is back.
            let mut reachable = false;
            for n in self.own_other_nodes().await.map(|(_, n)| n).unwrap_or_default() {
                reachable = reachable || self.rooms.route_to(&n).await.is_some();
            }
            if !reachable {
                return 0;
            }
        }
        let mut done = 0;
        let more = pen.is_some() && owed.len() > CONTACTS_A_PASS;
        for (contact, node) in owed.into_iter().take(CONTACTS_A_PASS) {
            if self.rooms.contact_removed(person, &contact).await.unwrap_or(true) {
                continue;
            }
            let asked = {
                let mut asks = self.contact_asks.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                let e = asks.entry(contact.clone()).or_insert((Instant::now(), 0));
                e.1 = e.1.saturating_add(1);
                e.0 = Instant::now() + contact_ask_wait(e.1);
                e.1
            };
            let code = self.rooms.contact_code_of(&node).await;
            let r = match &pen {
                Some(w) => self.rooms.address_to_contact(w, &contact, code.as_deref()).await.map_err(|e| e.to_string()),
                None => self.address_via_own_node(&contact, code.as_deref()).await.map(|()| true),
            };
            match r {
                Ok(true) => {
                    done += 1;
                    tracing::info!(contact = %contact, asked, "catch-up: this device is addressed to a contact now, so the two can link directly");
                }
                Ok(false) => tracing::debug!(contact = %contact, "catch-up: this device was addressed to a contact before"),
                Err(e) => tracing::info!(contact = %contact, asked, error = %e, "catch-up: this device is not addressed to a contact yet"),
            }
        }
        // The next few after a rest, not after the timer: a new device of
        // somebody with thirty contacts took over three minutes.
        if more && done > 0 {
            self.rooms.contact_came();
        }
        done
    }

    /// **One device of a person answers an invitation** (CC 3.1.3.1: two
    /// opposite replies by one invitee are contested and neither counts;
    /// formal/held_invitation `nogate`). Before this device answers, the
    /// person's other nodes are asked to yield; one that is answering the
    /// same invitation refuses, and this device then does not answer. A
    /// node that cannot be reached is not waited for: the claim is a guard
    /// between the person's own honest devices, never proof.
    ///
    /// # Errors
    /// The node that is answering it.
    pub async fn claim_invitation_answer(&self, room: &str) -> Result<(), String> {
        let Some((person, nodes)) = self.own_other_nodes().await else { return Ok(()) };
        let device = match self.rooms.own_device_key(&person).await {
            Ok(Some(d)) => d,
            _ => person.clone(),
        };
        let _ = self.rooms.claim_invitation_answer(room, true).await;
        let body = cde::encode(&crate::rooms::map(vec![("op", s("invite_claim")), ("device", s(&device)), ("room", s(room))]));
        for node in nodes {
            let Some(kid) = ciris_verify_core::edition2::identity_ref_thumbprint(&node) else { continue };
            let Some(destination) = self.rooms.route_to(&node).await else { continue };
            let g = self.mesh.handle().await;
            let Some(h) = g.as_ref() else { break };
            let answer = h.request(destination, &kid, SEAT_KIND, body.clone(), TELL_TIMEOUT).await;
            drop(g);
            // Only that answer stops this device: a node on an earlier
            // release refuses the op itself, and is not waited for.
            if matches!(&answer, Ok((Status::Refused(t), _)) if t == "add_device.invite_being_answered") {
                let _ = self.rooms.claim_invitation_answer(room, false).await;
                return Err(node);
            }
        }
        Ok(())
    }

    /// **A held invitation reaches every device of its person**
    /// (CIRISServer#982, formal/held_invitation). An invitation is sealed to
    /// the devices the invitee had when it was sent, and the mailbox hands a
    /// person's envelope to one node. So each node asks the person's other
    /// nodes for the unanswered invitations they hold and takes the ones it
    /// lacks, over the seat channel, in parts. The text is checked here as
    /// mail is: its proposal must name this person. Answers how many were
    /// taken.
    async fn take_held_invitations(&self, person: &str) -> usize {
        let Some((_, nodes)) = self.own_other_nodes().await else { return 0 };
        let device = match self.rooms.own_device_key(person).await {
            Ok(Some(d)) => d,
            _ => person.to_owned(),
        };
        let mut taken = 0;
        for node in nodes {
            let Some(kid) = ciris_verify_core::edition2::identity_ref_thumbprint(&node) else { continue };
            let Some(destination) = self.rooms.route_to(&node).await else { continue };
            let ask = |fields: Vec<(&'static str, Value)>| {
                let body = cde::encode(&crate::rooms::map(fields));
                async move {
                    let g = self.mesh.handle().await;
                    let h = g.as_ref()?;
                    match h.request(destination, &kid, SEAT_KIND, body, SEAT_TIMEOUT).await {
                        Ok((Status::Ok, b)) => cde::decode(&b).ok(),
                        _ => None,
                    }
                }
            };
            let Some(list) = ask(vec![("op", s("invites")), ("device", s(&device))]).await else { continue };
            let Some(Value::Array(items)) = list.get_text("invites") else { continue };
            for it in items {
                let (Some(room), Some(len)) = (text_of(it, "room"), it.get_text("len").and_then(Value::as_u64)) else { continue };
                let len = len as usize;
                if len == 0 || len > INVITE_MAX || self.rooms.invitation_settled(&room).await.unwrap_or(true) {
                    continue;
                }
                let mut pt: Vec<u8> = Vec::with_capacity(len);
                while pt.len() < len {
                    let Some(ans) = ask(vec![
                        ("op", s("invite_part")),
                        ("device", s(&device)),
                        ("room", s(&room)),
                        ("offset", Value::Uint(pt.len() as u64)),
                    ])
                    .await
                    else {
                        break;
                    };
                    match bytes_of(&ans, "part") {
                        Some(part) if !part.is_empty() => pt.extend_from_slice(&part),
                        _ => break,
                    }
                }
                if pt.len() != len {
                    tracing::debug!(room = %room, got = pt.len(), len, "catch-up: a held invitation was not read whole");
                    continue;
                }
                match self.rooms.take_passed_invitation(person, &pt).await {
                    Ok(true) => {
                        taken += 1;
                        tracing::info!(room = %room, from = %node, "catch-up: an invitation held by another device of the person is held here now");
                    }
                    Ok(false) => {}
                    Err(r) => tracing::info!(room = %room, refusal = %r, "catch-up: a passed invitation was not held"),
                }
            }
        }
        taken
    }

    /// Ask the person's other node for the person's voice over this device's
    /// occurrence addressed to `contact`, and add this device's voice.
    async fn occurrence_via_own_node(&self, person: &str, device: &str, contact: &str) -> Result<(), String> {
        let Some((_, nodes)) = self.own_other_nodes().await else {
            return Err(String::from("no other node of the person"));
        };
        let body = cde::encode(&crate::rooms::map(vec![
            ("op", s("occurrence_for")),
            ("device", s(device)),
            ("contact", s(contact)),
        ]));
        let mut said_: Vec<String> = Vec::new();
        for node in nodes {
            let Some(kid) = ciris_verify_core::edition2::identity_ref_thumbprint(&node) else { continue };
            let Some(destination) = self.rooms.route_to(&node).await else { continue };
            let g = self.mesh.handle().await;
            let Some(h) = g.as_ref() else { return Err(String::from("the mesh stopped")) };
            let answer = h.request(destination, &kid, SEAT_KIND, body.clone(), SEAT_TIMEOUT).await;
            drop(g);
            match answer {
                Ok((Status::Ok, b)) => {
                    let Some(st) = cde::decode(&b).ok().as_ref().and_then(|v| bytes_of(v, "occurrence")) else {
                        said_.push(format!("{node}: no occurrence in the answer"));
                        continue;
                    };
                    return self.rooms.add_own_occurrence_voice(person, &st).await.map_err(|r| r.to_string());
                }
                Ok((st, b)) => said_.push(format!("{node}: {st:?} {}", String::from_utf8_lossy(&b).chars().take(160).collect::<String>())),
                Err(e) => said_.push(format!("{node}: {e:?}")),
            }
        }
        Err(if said_.is_empty() { String::from("no route to another node of the person") } else { said_.join("; ") })
    }

    /// This node holds no key of its person (it joined by the code): ask
    /// the person's other nodes to address the person's rows to `contact`.
    /// `Ok(())` once one did.
    ///
    /// # Errors
    /// What each node answered, joined.
    pub async fn address_via_own_node(&self, contact: &str, code: Option<&str>) -> Result<(), String> {
        let Some((person, nodes)) = self.own_other_nodes().await else {
            return Err(String::from("this node has no person, or no other node of theirs"));
        };
        let device = match self.rooms.own_device_key(&person).await {
            Ok(Some(d)) => d,
            _ => person.clone(),
        };
        let mut fields = vec![
            ("op", s("address_contact")),
            ("device", s(&device)),
            ("contact", s(contact)),
            ("node", s(self.mesh.key_id())),
        ];
        if let Some(c) = code {
            fields.push(("code", s(c)));
        }
        let body = cde::encode(&crate::rooms::map(fields));
        let mut said_: Vec<String> = Vec::new();
        for node in nodes {
            let Some(kid) = ciris_verify_core::edition2::identity_ref_thumbprint(&node) else { continue };
            let Some(destination) = self.rooms.route_to(&node).await else {
                said_.push(format!("{node}: no route"));
                continue;
            };
            let g = self.mesh.handle().await;
            let Some(h) = g.as_ref() else { return Err(String::from("the mesh stopped")) };
            let answer = h.request(destination, &kid, SEAT_KIND, body.clone(), SEAT_TIMEOUT).await;
            drop(g);
            match answer {
                Ok((Status::Ok, body)) => {
                    // The person's voice over this device's occurrence,
                    // addressed to the contact: add this device's voice.
                    let decoded = cde::decode(&body).ok();
                    let mut bf = vec![("op", s("binding_for")), ("device", s(&device)), ("contact", s(contact)), ("node", s(self.mesh.key_id()))];
                    if let Some(c) = code {
                        bf.push(("code", s(c)));
                    }
                    let g = self.mesh.handle().await;
                    let Some(h) = g.as_ref() else { return Err(String::from("the mesh stopped")) };
                    let bans = h.request(destination, &kid, SEAT_KIND, cde::encode(&crate::rooms::map(bf)), SEAT_TIMEOUT).await;
                    drop(g);
                    match bans {
                        Ok((Status::Ok, bb)) => {
                            if let Some(st) = cde::decode(&bb).ok().as_ref().and_then(|v| bytes_of(v, "binding")) {
                                if let Err(r) = self.rooms.add_own_binding_voice(&st).await {
                                    return Err(format!("{node}: this node's binding for the contact: {r}"));
                                }
                            }
                        }
                        other => tracing::warn!(node = %node, answer = ?other.map(|(st, _)| st),
                            "add-device: the person's node did not sign this node's binding for the contact"),
                    }
                    if let Some(st) = decoded.as_ref().and_then(|v| bytes_of(v, "occurrence")) {
                        if let Err(r) = self.rooms.add_own_occurrence_voice(&person, &st).await {
                            return Err(format!("{node}: this device's occurrence for the contact: {r}"));
                        }
                    }
                    return Ok(());
                }
                Ok((st, b)) => said_.push(format!("{node}: {st:?} {}", String::from_utf8_lossy(&b).chars().take(200).collect::<String>())),
                Err(e) => said_.push(format!("{node}: {e:?}")),
            }
        }
        Err(if said_.is_empty() { String::from("no other node of the person") } else { said_.join("; ") })
    }

    /// This node holds no key of its person, and its device key is not
    /// seated yet: ask the person's other nodes to end `contact` for the
    /// person (CIRISServer#956, as [`Self::address_via_own_node`] asks them
    /// to address one). The rows that node signs are the person's at `self`,
    /// so they reach this node by replication. Answers how many rows it
    /// wrote.
    ///
    /// # Errors
    /// What each node answered, joined.
    pub async fn end_via_own_node(&self, contact: &str) -> Result<usize, String> {
        let Some((person, nodes)) = self.own_other_nodes().await else {
            return Err(String::from("this node has no person, or no other node of theirs"));
        };
        // The seat channel names the asking device (as `address_contact`).
        let device = match self.rooms.own_device_key(&person).await {
            Ok(Some(d)) => d,
            _ => person.clone(),
        };
        let body = cde::encode(&crate::rooms::map(vec![
            ("op", s("end_contact")),
            ("device", s(&device)),
            ("contact", s(contact)),
        ]));
        let mut said_: Vec<String> = Vec::new();
        for node in nodes {
            let Some(kid) = ciris_verify_core::edition2::identity_ref_thumbprint(&node) else { continue };
            let Some(destination) = self.rooms.route_to(&node).await else {
                said_.push(format!("{node}: no route"));
                continue;
            };
            let g = self.mesh.handle().await;
            let Some(h) = g.as_ref() else { return Err(String::from("the mesh stopped")) };
            let answer = h.request(destination, &kid, SEAT_KIND, body.clone(), SEAT_TIMEOUT).await;
            drop(g);
            match answer {
                Ok((Status::Ok, b)) => {
                    let ended = cde::decode(&b).ok().as_ref().and_then(|v| v.get_text("ended")).and_then(Value::as_u64).unwrap_or(0);
                    return Ok(usize::try_from(ended).unwrap_or(0));
                }
                Ok((st, b)) => said_.push(format!("{node}: {st:?} {}", String::from_utf8_lossy(&b).chars().take(200).collect::<String>())),
                Err(e) => said_.push(format!("{node}: {e:?}")),
            }
        }
        Err(if said_.is_empty() { String::from("no other node of the person") } else { said_.join("; ") })
    }

    /// Another node of the person asked to end a contact for the person
    /// ([`Self::end_via_own_node`]): signed here, with the person's pen.
    async fn end_for_own_node(&self, person: &str, p: &Value) -> (Status, Vec<u8>) {
        let Some(contact) = text_of(p, "contact") else {
            return said("add_device.malformed_body", String::from("end_contact lacks contact"));
        };
        let Some(pen) = self.person_pen_here(person).await else {
            return said("add_device.owner_binding_unavailable", String::from("the person's pen is not open here"));
        };
        match self.rooms.end_contact(&pen, &contact).await {
            Ok(n) => {
                tracing::info!(person = %person, contact = %contact, rows = n,
                    "add-device: the person's contact was ended here for another node of theirs");
                (Status::Ok, cde::encode(&crate::rooms::map(vec![("ended", Value::Uint(n as u64))])))
            }
            Err(r) => said(seat_reason(r.reason), r.detail),
        }
    }

    /// A seat request from outside a join (CIRISServer#976). It is answered
    /// only for a node this node's own person owns (the person's signed
    /// owner binding of the sender, as this node's store reads it): the
    /// person's rooms, the placement of that node's own key in one, and the
    /// word that the sender's rooms changed. Anything else is refused as a
    /// request no join waits for.
    async fn on_own_node(&self, op: &str, device: &str, p: &Value, sender: &str) -> (Status, Vec<u8>) {
        if !matches!(op, "rooms" | "room_key" | "room_key_done" | "rooms_changed" | "address_contact" | "end_contact" | "occurrence_for" | "binding_for" | "invites" | "invite_part" | "invite_claim" | "voice_proof" | "node_row") {
            return said("add_device.not_awaiting", device);
        }
        let Some((person, nodes)) = self.own_other_nodes().await else {
            return said("add_device.not_awaiting", device);
        };
        // A device whose join ended before this node had this: it says so again.
        if op == "node_row" {
            return self.on_node_row(p, sender, &person).await;
        }
        if !nodes.iter().any(|n| n == sender) {
            return said("add_device.not_awaiting", device);
        }
        if op == "rooms_changed" {
            self.follow.notify_one();
            return (Status::Ok, cde::encode(&crate::rooms::map(vec![])));
        }
        if op == "address_contact" {
            return self.address_for_own_node(&person, p).await;
        }
        if op == "end_contact" {
            return self.end_for_own_node(&person, p).await;
        }
        if op == "occurrence_for" {
            return self.occurrence_for_own_node(&person, p).await;
        }
        if op == "binding_for" {
            return self.binding_for_own_node(&person, p).await;
        }
        // A held invitation, passed to another device of the person
        // (formal/held_invitation: this door answers only for a node the
        // person owns; only unanswered invitations are listed).
        if op == "invites" {
            // 0.7.8: one that is over is not handed on; the other device would
            // show it, and could say yes to it.
            self.rooms.drop_dead_invitations().await;
            return match self.rooms.passable_invitations().await {
                Ok(list) => (
                    Status::Ok,
                    cde::encode(&crate::rooms::map(vec![(
                        "invites",
                        Value::Array(
                            list.iter()
                                .map(|(room, len)| crate::rooms::map(vec![("room", s(room)), ("len", Value::Uint(*len as u64))]))
                                .collect(),
                        ),
                    )])),
                ),
                Err(r) => said(seat_reason(r.reason), r.detail),
            };
        }
        // One device of the person answers an invitation: the asking
        // device is about to; this one yields unless it is answering too.
        if op == "invite_claim" {
            let Some(room) = text_of(p, "room") else {
                return said("add_device.malformed_body", String::from("invite_claim lacks room"));
            };
            return match self.rooms.yield_invitation_answer(&room).await {
                Ok(true) => (Status::Ok, cde::encode(&crate::rooms::map(vec![("yielded", Value::Bool(true))]))),
                Ok(false) => said("add_device.invite_being_answered", String::from("this device is answering that invitation")),
                Err(r) => said(seat_reason(r.reason), r.detail),
            };
        }
        if op == "invite_part" {
            let (Some(room), Some(offset)) = (text_of(p, "room"), p.get_text("offset").and_then(Value::as_u64)) else {
                return said("add_device.malformed_body", String::from("invite_part lacks room or offset"));
            };
            return match self.rooms.invitation_part(&room, offset as usize, INVITE_PART).await {
                Ok(Some(bytes)) => (Status::Ok, cde::encode(&crate::rooms::map(vec![("part", b(&bytes))]))),
                Ok(None) => said("add_device.not_awaiting", String::from("no such held invitation")),
                Err(r) => said(seat_reason(r.reason), r.detail),
            };
        }
        self.room_op(op, &person, device, p).await
    }

    // ── B: the new device's side ──

    /// Where this device's join stands.
    pub fn progress(&self) -> Progress {
        self.lock()
            .outgoing
            .as_ref()
            .map_or_else(|| Progress { state: "idle".into(), ..Progress::default() }, |o| o.progress.clone())
    }

    fn update(&self, f: impl FnOnce(&mut Progress)) {
        if let Some(o) = self.lock().outgoing.as_mut() {
            f(&mut o.progress);
        }
    }

    fn fail(&self, state: &str, id: &'static str, detail: impl std::fmt::Display) {
        let detail = detail.to_string();
        tracing::info!(reason = id, detail = %detail, "add-device: this device's join ended");
        self.update(|p| {
            p.state = state.into();
            p.reason_id = Some(id.into());
            p.error = Some(text(id).into());
            p.detail = Some(detail);
        });
    }

    /// Start this device's join to the person and node `target` names.
    ///
    /// # Errors
    /// `add_device.join_in_flight` while one runs.
    pub fn start_join(self: &Arc<Self>, target: Target, device_class: String, label: String, via_code: bool) -> Result<Progress, &'static str> {
        let mut raw = [0u8; 32];
        if ciris_crypto::random::fill(&mut raw).is_err() {
            return Err("add_device.no_transport");
        }
        let pickup = {
            use base64::Engine as _;
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
        };
        let progress = Progress {
            state: "dialling".into(),
            person: Some(target.person.clone()),
            owner_node: Some(target.node.clone()),
            via: Some(if via_code { "contact_code" } else { "mesh" }.into()),
            ..Progress::default()
        };
        {
            let mut g = self.lock();
            if g.outgoing_live() {
                return Err("add_device.join_in_flight");
            }
            g.outgoing = Some(Outgoing {
                progress: progress.clone(),
                expect_link: None,
                target_destination: target.destination,
                target_node: target.node.clone(),
                task: None,
                pickup: pickup.clone(),
                session_for: None,
            });
        }
        let me = Arc::clone(self);
        let task = tokio::spawn(async move { me.run_join(target, device_class, label, via_code).await });
        if let Some(o) = self.lock().outgoing.as_mut() {
            o.task = Some(task.abort_handle());
        }
        Ok(Progress { session_pickup: Some(pickup), ..progress })
    }

    /// Collect the owner session this device's join earned: once, by the
    /// caller that started the join (it holds `pickup`), within
    /// [`JOIN_SESSION_TTL`] of the node becoming the person's.
    ///
    /// # Errors
    /// The refusal's status and id.
    pub fn collect_session(&self, pickup: &str) -> Result<String, (StatusCode, &'static str)> {
        use subtle::ConstantTimeEq as _;
        let mut g = self.lock();
        let Some(o) = g.outgoing.as_mut() else {
            return Err((StatusCode::CONFLICT, "add_device.session_not_ready"));
        };
        let same: bool = pickup.as_bytes().ct_eq(o.pickup.as_bytes()).into();
        if !same {
            return Err((StatusCode::UNAUTHORIZED, "add_device.session_pickup_invalid"));
        }
        match o.session_for.take() {
            Some((wa_id, at)) if at.elapsed() <= JOIN_SESSION_TTL => {
                o.progress.session = Some("collected".into());
                Ok(wa_id)
            }
            Some(_) => {
                o.progress.session = None;
                Err((StatusCode::NOT_FOUND, "add_device.session_collected"))
            }
            None if o.progress.session.as_deref() == Some("collected") => Err((StatusCode::NOT_FOUND, "add_device.session_collected")),
            None => Err((StatusCode::CONFLICT, "add_device.session_not_ready")),
        }
    }

    /// Cancel this device's join: the request is dropped, nothing is put.
    pub fn cancel_join(&self) -> Progress {
        let mut g = self.lock();
        if let Some(o) = g.outgoing.as_mut() {
            if !o.progress.terminal() {
                if let Some(t) = o.task.take() {
                    t.abort();
                }
                o.progress.state = "cancelled".into();
                o.progress.reason_id = Some("add_device.cancelled".into());
                o.progress.error = Some(text("add_device.cancelled").into());
            }
        }
        g.outgoing.as_ref().map(|o| o.progress.clone()).unwrap_or_default()
    }

    async fn run_join(self: Arc<Self>, target: Target, device_class: String, label: String, via_code: bool) {
        let offer = match self.rooms.device_join_offer(&target.person).await {
            Ok(o) => o,
            Err(r) => return self.fail("failed", "add_device.seat_failed", format!("{}: {}", r.reason, r.detail)),
        };
        self.update(|p| p.device_key_id = Some(offer.device.clone()));
        let g = self.mesh.handle().await;
        let Some(h) = g.as_ref() else {
            return self.fail("failed", "add_device.no_transport", String::from("the mesh stopped"));
        };
        // THE CODE IS DIALLED FIRST, always. A new device on its first run
        // shares no mesh with the owner's node: the address the code carries
        // is the only way to it (Client 12-06: with no bootstrap the default
        // path ended `add_device.unreachable` and the owner's node saw no
        // inbound). With `via: "contact_code"` a dial that does not open is
        // the join's failure, as before; by default it is tried and, if it
        // does not open, the request below still goes out over whatever
        // route the mesh has.
        {
            let code = ContactCode::new(target.code.as_bytes());
            let t0 = Instant::now();
            loop {
                match h.dial_contact_code(&code).await {
                    Ok(link) => {
                        // The dialled link may already be folded into another
                        // to the same node; the survivor is the one to watch.
                        let link = h.current_link(link).unwrap_or(link);
                        tracing::info!(link = link.0, "add device: the code's dial opened a link to the owner's node");
                        if let Some(o) = self.lock().outgoing.as_mut() {
                            o.expect_link = Some(link.0);
                            o.progress.link = Some(link.0);
                            o.progress.waiting_on = None;
                        }
                        break;
                    }
                    Err(DialError::Waiting(t)) => {
                        self.update(|p| p.waiting_on = Some(t.to_owned()));
                        if t0.elapsed() >= CONTACT_DIAL_WAIT {
                            if via_code {
                                return self.fail("failed", "add_device.contact_dial_waiting", t);
                            }
                            tracing::info!(waiting = t, "add device: the code's dial is still waiting; asking over the mesh");
                            break;
                        }
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                    Err(e) => {
                        if via_code {
                            return self.fail("failed", "add_device.contact_dial_refused", e.token());
                        }
                        tracing::info!(refusal = e.token(), "add device: the code's dial did not open; asking over the mesh");
                        break;
                    }
                }
            }
        }
        let payload = cde::encode(&crate::rooms::map(vec![
            ("v", Value::Uint(PAYLOAD_V)),
            ("person", s(&target.person)),
            ("record", b(&offer.record)),
            ("binding", b(&offer.binding)),
            ("device_class", s(&device_class)),
            ("label", s(&label)),
        ]));
        // A link that is not up yet (no path to the node so far) is asked
        // again for a bounded while; anything that reached the owner's node is
        // never sent twice.
        let t0 = Instant::now();
        tracing::info!(
            node = %target.node,
            link = ?self.lock().outgoing.as_ref().and_then(|o| o.expect_link),
            wait_secs = JOIN_TIMEOUT.as_secs(),
            "add device: the join request is handed to the mesh (link is the code's dialled link, or none: it goes over whatever route the mesh has)"
        );
        let answer = loop {
            let a = h
                .request(target.destination, &target.node_kid, JOIN_KIND, payload.clone(), JOIN_TIMEOUT)
                .await;
            match &a {
                Err(ciris_edge::mesh::node::MeshError::NoLink | ciris_edge::mesh::node::MeshError::Dial(_))
                    if t0.elapsed() < DIAL_RETRY =>
                {
                    self.update(|p| p.waiting_on = Some(format!("{a:?}")));
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
                _ => break a,
            }
        };
        self.update(|p| p.waiting_on = None);
        let body = match answer {
            Ok((Status::Ok, body)) => body,
            Ok((Status::Refused(t), _)) => {
                let id = edge_reason(&t);
                let state = match id {
                    "add_device.denied" => "denied",
                    "add_device.expired" => "expired",
                    _ => "failed",
                };
                return self.fail(state, id, t);
            }
            Ok((Status::Busy, _)) => return self.fail("failed", "add_device.owner_busy", String::from("busy")),
            Err(e) => return self.fail("failed", "add_device.unreachable", format!("{e:?}")),
        };
        self.update(|p| p.state = "seating".into());
        let Ok(a) = cde::decode(&body) else {
            return self.fail("failed", "add_device.unexpected", String::from("the owner's answer does not decode"));
        };
        let (Some(device), Some(occurrence)) = (text_of(&a, "device"), bytes_of(&a, "occurrence")) else {
            return self.fail("failed", "add_device.unexpected", String::from("the owner's answer lacks device or occurrence"));
        };
        if device != offer.device {
            return self.fail("failed", "add_device.seat_failed", format!("seated {device}, not this device's {}", offer.device));
        }
        let voice = match self.rooms.device_voice(&target.person, &occurrence).await {
            Ok(v) => v,
            Err(r) => return self.fail("failed", "add_device.seat_failed", format!("{}: {}", r.reason, r.detail)),
        };
        let ask = |p: Value| h.request(target.destination, &target.node_kid, SEAT_KIND, cde::encode(&p), SEAT_TIMEOUT);
        let seat = match ask(crate::rooms::map(vec![("op", s("voice")), ("device", s(&device)), ("voice", b(&voice))])).await {
            Ok((Status::Ok, body)) => body,
            Ok((Status::Refused(t), _)) => return self.fail("failed", edge_reason(&t), t),
            other => return self.fail("failed", "add_device.unreachable", format!("{other:?}")),
        };
        let Ok(sv) = cde::decode(&seat) else {
            return self.fail("failed", "add_device.unexpected", String::from("the seat answer does not decode"));
        };
        let seated_at_owner = matches!(sv.get_text("seated"), Some(Value::Bool(true)));
        let count = sv.get_text("carry_count").and_then(Value::as_u64).unwrap_or(0);
        let mut carry: Vec<Vec<u8>> = match sv.get_text("carry") {
            Some(Value::Array(a)) => a.iter().filter_map(Value::as_bytes).map(<[u8]>::to_vec).collect(),
            _ => Vec::new(),
        };
        while (carry.len() as u64) < count {
            let i = carry.len() as u64;
            match ask(crate::rooms::map(vec![("op", s("carry")), ("device", s(&device)), ("index", Value::Uint(i))])).await {
                Ok((Status::Ok, body)) => match cde::decode(&body).ok().and_then(|v| bytes_of(&v, "statement")) {
                    Some(st) => carry.push(st),
                    None => return self.fail("failed", "add_device.seat_failed", format!("carried row {i} does not decode")),
                },
                other => return self.fail("failed", "add_device.seat_failed", format!("carried row {i}: {other:?}")),
            }
        }
        drop(g);
        // A repeat answer (the owner seated this device on an earlier join
        // whose answer never arrived) carries the record the seat was made
        // against. That record is put, not this join's newer one: the seat's
        // statement is older than the newer record (CIRISServer#996 round 3).
        let (carry, record) = match carried_own_record(&carry, &device) {
            Some(i) => {
                let mut rest = carry;
                let first = rest.remove(i);
                tracing::info!(device = %device, "add-device: the seat was answered again; the record it was made against is put");
                (rest, first)
            }
            None => (carry, offer.record.clone()),
        };
        let mut later = match self.rooms.accept_seat_in_part(&carry, &record, &occurrence, &voice).await {
            Ok(l) => l,
            Err(r) => return self.fail("failed", "add_device.seat_failed", format!("{}: {}", r.reason, r.detail)),
        };
        let mut here = self.rooms.device_seated(&target.person, &device).await.unwrap_or(false);
        // 0.6 rev 20: this node becomes the person's node too. 0.7.14: also where
        // the device does not read as seated yet because the list was changed
        // before, and rows it stands on are for the person's own nodes alone.
        let node_owner = if here || (seated_at_owner && !later.is_empty()) {
            let g = self.mesh.handle().await;
            match g.as_ref() {
                Some(h) => {
                    let a = h
                        .request(
                            target.destination,
                            &target.node_kid,
                            SEAT_KIND,
                            cde::encode(&crate::rooms::map(vec![("op", s("owner_binding")), ("device", s(&device)), ("private_first", Value::Uint(1))])),
                            SEAT_TIMEOUT,
                        )
                        .await;
                    drop(g);
                    let bound = self.bind_node(&target.person, a).await;
                    if matches!(bound.state.as_str(), "bound" | "already_owned") {
                        self.exchange_node_rows(&target, &device).await;
                    }
                    bound
                }
                None => NodeOwner::refused("add_device.no_transport", String::from("the mesh stopped")),
            }
        } else {
            NodeOwner::refused("add_device.seat_failed", String::from("the device is not seated here"))
        };
        if !here && matches!(node_owner.state.as_str(), "bound" | "already_owned") {
            // Theirs now: the rest of what the list stands on is taken, and what
            // was not carried comes with the person's rows.
            let until = Instant::now() + LIST_COMES_WITHIN;
            loop {
                later = self.rooms.take_what_goes(later).await;
                here = self.rooms.device_seated(&target.person, &device).await.unwrap_or(false);
                if here || Instant::now() >= until {
                    break;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            tracing::info!(here, not_taken = later.len(), "add-device: the person's list, with what it stands on");
        }
        // The node is the person's: their account stands here, and the app that
        // asked to join may collect their session (once, over loopback).
        let session = if here && matches!(node_owner.state.as_str(), "bound" | "already_owned") {
            match crate::auth::bootstrap::auto_mint_root_if_needed(&self.rooms.engine, &target.person, true).await {
                Ok(_) => {
                    let wa_id = crate::auth::bootstrap::root_wa_id_for_identity(&target.person);
                    // CIRISServer#992: a sign-in made here before the join is
                    // the owner's; it reaches the owner from now on.
                    crate::auth::pending_owner::apply(&self.rooms.engine, &wa_id).await;
                    if let Some(o) = self.lock().outgoing.as_mut() {
                        o.session_for = Some((wa_id, Instant::now()));
                    }
                    Some("waiting")
                }
                Err(e) => {
                    tracing::warn!(person = %target.person, error = %e, "add-device: the owner's account could not be written here");
                    Some("unavailable")
                }
            }
        } else {
            None
        };
        // CIRISServer#949: this device's own room key in each of the person's
        // rooms, so their rows (chats, files, roster) replicate here.
        let rooms_seated = if here && matches!(node_owner.state.as_str(), "bound" | "already_owned") {
            Some(self.seat_in_rooms_at(target.destination, &target.node_kid, &target.person, &device, true).await)
        } else {
            None
        };
        tracing::info!(person = %target.person, device = %device, seated_here = here, seated_at_owner,
            node_owner = %node_owner.state, session = ?session, rooms_seated = ?rooms_seated,
            "add-device: this device's join finished");
        if here && matches!(node_owner.state.as_str(), "bound" | "already_owned") {
            // This device is a live device of the person and this node is
            // theirs: the mail loop's pen opens from now on (through the
            // seated device key), so it is opened now and the mailbox told
            // whose mail to take. Since 0.7.6 a read opens no pen itself;
            // without this the loop's next try came up to 30 s after the join.
            crate::room_mail::poke();
        }
        self.update(|p| {
            p.session = session.map(str::to_owned);
            p.state = if here { "seated" } else { "failed" }.into();
            p.seated_at_owner = Some(seated_at_owner);
            p.node_owner = Some(node_owner.state.clone());
            p.node_owner_reason_id = node_owner.reason_id.map(str::to_owned);
            p.node_owner_detail = node_owner.detail.clone();
            if !here {
                p.reason_id = Some("add_device.seat_failed".into());
                p.error = Some(text("add_device.seat_failed").into());
                p.detail = Some("this node does not read the device as the person's live device".into());
            }
        });
    }
}

impl AddDevice {
    /// Take this node's own room key in every private room its person holds
    /// a seated voice in on another node of theirs (CIRISServer#949; CC
    /// 3.3.6.4), at `destination`. Per room this node holds no standing key
    /// in: mint the key in the person's voice here, have the other node
    /// place it (its room key signs), cosign it and bind this node in the
    /// room. Answers (seated, tried). A room that fails is logged and the
    /// rest go on; a key minted and not concluded is taken up again.
    ///
    /// Run at the end of a join (`at_join`), and again whenever the person's
    /// rooms may have grown ([`Self::follow_person_rooms`], CIRISServer#976:
    /// a room founded or joined after the join reached no later device).
    async fn seat_in_rooms_at(
        &self,
        destination: [u8; 16],
        node_kid: &[u8; 32],
        person: &str,
        device: &str,
        at_join: bool,
    ) -> (usize, usize) {
        let ask = |p: Value| async move { self.ask_own_node(destination, node_kid, &p).await };
        let mut name_seen: Option<String> = None;
        let mut speaks: Option<bool> = None;
        let list = match ask(crate::rooms::map(vec![("op", s("rooms")), ("device", s(device))])).await {
            Ok((Status::Ok, body)) => match cde::decode(&body).ok().and_then(|v| {
                speaks = v.get_text("speaks").and_then(|x| match x {
                    Value::Bool(b) => Some(*b),
                    _ => None,
                });
                // The person's name, as their other device holds it.
                if let Some(name) = text_of(&v, "name").filter(|n| !n.is_empty()) {
                    name_seen = Some(name);
                }
                v.get_text("rooms").cloned()
            }) {
                Some(Value::Array(a)) => {
                    // A pair room the other device names is a room of two
                    // here as well (0.7.8: every one, as a union; which of
                    // them is the chat is read from the rows).
                    for r in &a {
                        if let (Some(g), Some(other)) = (text_of(r, "group"), text_of(r, "pair_with")) {
                            let both = r.get_text("both").and_then(|v| match v {
                                Value::Bool(x) => Some(*x),
                                _ => None,
                            });
                            self.rooms.take_word_of_own_device(&other, &g, both).await;
                        }
                    }
                    // "There is no chat" is known once a DEVICE of the person
                    // has said which there are. A server they own names none,
                    // and answering first it would have ended the wait. Up to
                    // 0.7.7 a node does not say what it is: a device knows its
                    // person's name.
                    let device_of_theirs = speaks.unwrap_or(name_seen.is_some()) || !a.is_empty();
                    self.rooms.note_own_server(&ciris_verify_core::edition2::identity_ref(node_kid), !device_of_theirs);
                    if device_of_theirs {
                        self.rooms.catch_up_ended(person).await;
                    }
                    crate::connect_requests::end_where_a_chat_is(&self.rooms, person).await;
                    a.iter()
                        .filter_map(|r| Some((text_of(r, "group")?, text_of(r, "voice")?)))
                        .collect::<Vec<_>>()
                }
                _ => Vec::new(),
            },
            other => {
                if at_join {
                    tracing::warn!(person = %person, answer = ?other, "add-device: the owner's node did not list the person's rooms");
                } else {
                    // The other node may not read this node as its person's
                    // yet (an owner binding arriving statement by statement
                    // reads as no owner for a moment): asked again soon.
                    // Or it never got what says so, when the join ended early.
                    if matches!(&other, Ok((Status::Refused(t), _)) if t == "add_device.not_awaiting") {
                        let given = self.give_node_rows(destination, node_kid, device).await;
                        tracing::info!(person = %person, given, "add-device: another node of the person did not know this one is theirs; it was told again");
                    }
                    self.follow_again.store(true, std::sync::atomic::Ordering::Relaxed);
                    tracing::debug!(person = %person, answer = ?other, "add-device: another node of the person did not list the person's rooms");
                }
                return (0, 0);
            }
        };
        if let Some(name) = name_seen {
            self.rooms.adopt_person_name(person, &name).await;
        }
        let (mut seated, mut tried) = (0, 0);
        for (group, voice) in &list {
            // The key was made here before and never came through: see below.
            let mut again = false;
            // A room this node already holds a standing key in is done.
            if matches!(self.rooms.device_room_key(group).await, Ok(crate::rooms::DeviceRoomKey::Held)) {
                match self.rooms.give_up_a_key_never_let_in(person, group, voice).await {
                    Some(true) => {}
                    Some(false) if self.rooms.a_key_was_half_taken(person, group).await => {
                        tracing::info!(room = %group, "add-device: this device's key in a room of the person was never finished; it is taken again");
                        again = true;
                    }
                    Some(false) => continue,
                    None => {
                        // Counted as tried: this is asked again in seconds.
                        tried += 1;
                        continue;
                    }
                }
            }
            tried += 1;
            self.rooms.note_key_taken(group);
            let record = match self.rooms.mint_device_room_key(person, group, voice).await {
                Ok(r) => r,
                Err(r) => {
                    tracing::warn!(room = %group, reason = r.reason, detail = %r.detail, "add-device: no room key minted for a room of the person");
                    continue;
                }
            };
            // The rows that prove the placing key under the voice, first
            // (persist 62.8.0; order does not matter once all are held).
            let mut index = 0u64;
            loop {
                let got = match ask(crate::rooms::map(vec![
                    ("op", s("voice_proof")),
                    ("device", s(device)),
                    ("group", s(group)),
                    ("index", Value::Uint(index)),
                ]))
                .await
                {
                    Ok((Status::Ok, body)) => cde::decode(&body).ok(),
                    _ => None,
                };
                let Some(v) = got else { break };
                let Some(st) = bytes_of(&v, "statement") else { break };
                self.rooms.take_voice_proof(&st).await;
                index += 1;
                if index >= v.get_text("count").and_then(Value::as_u64).unwrap_or(0) || index >= 16 {
                    break;
                }
            }
            let placed = match ask(crate::rooms::map(vec![
                ("op", s("room_key")),
                ("device", s(device)),
                ("group", s(group)),
                ("record", b(&record)),
            ]))
            .await
            {
                Ok((Status::Ok, body)) => cde::decode(&body).ok().and_then(|v| bytes_of(&v, "statement")),
                other => {
                    tracing::warn!(room = %group, answer = ?other, "add-device: the owner's node did not place this device's room key");
                    None
                }
            };
            let Some(placed) = placed else { continue };
            match self.rooms.finish_device_room_key(group, &placed).await {
                Ok(mut back) => {
                    if again {
                        // The other device builds each placement on the one
                        // before. This device's own signature under the first
                        // was made here and never reached it (stopped in
                        // between), and so nothing after it concludes there,
                        // whatever new statements come: all this device can
                        // prove its key with goes along.
                        let mut all = self.rooms.voice_proofs(group).await;
                        back.retain(|st| !all.contains(st));
                        all.append(&mut back);
                        back = all;
                    }
                    // One statement per request: a composite-signed statement
                    // is several KB, and the request payload is bounded.
                    for st in &back {
                        let answer = ask(crate::rooms::map(vec![
                            ("op", s("room_key_done")),
                            ("device", s(device)),
                            ("statements", Value::Array(vec![b(st)])),
                        ]))
                        .await;
                        if !matches!(answer, Ok((Status::Ok, _))) {
                            tracing::warn!(room = %group, answer = ?answer, "add-device: the owner's node did not take a statement of this device's room key");
                        }
                    }
                    seated += 1;
                    tracing::info!(room = %group, "add-device: this device holds its own room key in a room of the person");
                }
                Err(r) => tracing::warn!(room = %group, reason = r.reason, detail = %r.detail, "add-device: this device's room key was not concluded"),
            }
        }
        if seated > 0 {
            // This device holds a room key it did not hold: the room's mail
            // is read now, not at the loop's next idle poll.
            crate::room_mail::wake();
        }
        (seated, tried)
    }

    /// **A node's seats follow its person's rooms** (CIRISServer#976). Ask
    /// each other node of this node's person for the person's rooms, and
    /// take this node's own key in every one it holds none in. Any node of
    /// the person asks any other: the first device learns of a room a later
    /// device founded the same way.
    async fn follow_person_rooms(&self) {
        if self.lock().outgoing_live() {
            return;
        }
        let _one = self.following.lock().await;
        let Some((person, nodes)) = self.own_other_nodes().await else { return };
        let device = match self.rooms.own_device_key(&person).await {
            Ok(Some(d)) => d,
            _ => person.clone(),
        };
        for node in nodes {
            let Some(kid) = ciris_verify_core::edition2::identity_ref_thumbprint(&node) else { continue };
            let Some(destination) = self.rooms.route_to(&node).await else { continue };
            let (seated, tried) = self.seat_in_rooms_at(destination, &kid, &person, &device, false).await;
            if seated < tried {
                // A room this node could not take its key in (the other
                // node refused the placement, or did not answer): again
                // soon, not at the five-minute timer.
                self.follow_again.store(true, std::sync::atomic::Ordering::Relaxed);
            }
            if tried > 0 {
                tracing::info!(person = %person, node = %node, seated, tried,
                    "add-device: this node took its own key in rooms of its person it held none in");
            }
        }
    }

    /// Tell the person's other nodes that this node's rooms changed: each
    /// then runs [`Self::follow_person_rooms`]. Whether each that can be reached
    /// took it; one that never does learns it at its next timed pass.
    async fn tell_own_nodes(&self) -> bool {
        let Some((person, nodes)) = self.own_other_nodes().await else { return true };
        let mut all = true;
        let device = match self.rooms.own_device_key(&person).await {
            Ok(Some(d)) => d,
            _ => person.clone(),
        };
        let body = cde::encode(&crate::rooms::map(vec![("op", s("rooms_changed")), ("device", s(&device))]));
        for node in nodes {
            let Some(kid) = ciris_verify_core::edition2::identity_ref_thumbprint(&node) else { continue };
            let Some(destination) = self.rooms.route_to(&node).await else { continue };
            let g = self.mesh.handle().await;
            let Some(h) = g.as_ref() else { return true };
            let answer = h.request(destination, &kid, SEAT_KIND, body.clone(), TELL_TIMEOUT).await;
            drop(g);
            let told = matches!(answer, Ok((Status::Ok, _)));
            all &= told;
            tracing::debug!(node = %node, told, "add-device: another node of the person was told this node's rooms changed");
        }
        all
    }

    /// The task behind [`Self::follow_person_rooms`]: on a timer, when
    /// another node of the person says its rooms changed, and (the other
    /// way) telling them when this node's did.
    /// The catch-up passes, in their own task: a pass waits on mesh
    /// requests, and inside the follow loop it held up the word that the
    /// person's rooms changed (a notification not waited on is lost).
    ///
    /// Since 0.7.9 a contact that came to this device from another one of the
    /// person's brings a pass at once. On a device that had just joined, the
    /// contact was known within a second and this device addressed to it up
    /// to 20 s later, at the timer; until then its node sent nothing that says
    /// who it is, and the contact stood there without a name (2026-12-24: 9 to
    /// 13 s on 17 of 42 devices).
    async fn owed_loop(self: Arc<Self>) {
        let mut next = tokio::time::Instant::now() + OWED_FIRST;
        loop {
            tokio::select! {
                () = tokio::time::sleep_until(next) => {}
                () = self.rooms.contact_to_address() => {}
            }
            let began = tokio::time::Instant::now();
            let _ = self.owed_pass().await;
            let ended = tokio::time::Instant::now();
            next = ended + OWED_EVERY;
            tokio::time::sleep(owed_rest(ended - began)).await;
        }
    }

    /// How long until the next timed pass.
    async fn follow_wait(&self) -> Duration {
        let owed = match self.own_person().await {
            Some((_, person)) => {
                self.rooms.own_devices_owe_their_rooms(&person).await || self.rooms.a_key_waits_for_its_room(&person).await
            }
            // Nobody's yet: a join can make it a person's device any moment,
            // and the other device's word that its rooms changed can come
            // before this node reads that device as its person's.
            None => true,
        };
        if owed { FOLLOW_WHILE_OWED } else { FOLLOW_EVERY }
    }

    /// Waits until another node of the person that was not linked at the last
    /// look is linked. `seen` moves only once a look is through, so a look that
    /// was cut short is made again.
    async fn own_node_came(&self, seen: &mut std::collections::BTreeSet<String>) {
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let now = self.rooms.linked_nodes();
            let came = !now.is_subset(seen)
                && self.own_other_nodes().await.is_some_and(|(_, nodes)| nodes.iter().any(|n| now.contains(n) && !seen.contains(n)));
            *seen = now;
            if came {
                return;
            }
        }
    }

    async fn follow_loop(self: Arc<Self>) {
        let mut next = tokio::time::Instant::now() + FOLLOW_FIRST;
        let mut seen = std::collections::BTreeSet::new();
        let mut quick = 0u32;
        // When the word that the rooms changed is said again, and how often it was.
        let mut again: Option<(tokio::time::Instant, usize)> = None;
        loop {
            let tell_at = again.map(|(at, _)| at);
            tokio::select! {
                () = async { match tell_at { Some(at) => tokio::time::sleep_until(at).await, None => std::future::pending().await } } => {
                    let said = again.map_or(0, |(_, n)| n);
                    again = if self.tell_own_nodes().await { None } else { TELL_AGAIN.get(said).map(|d| (tokio::time::Instant::now() + *d, said + 1)) };
                }
                () = tokio::time::sleep_until(next) => {
                    self.follow_person_rooms().await;
                    next = tokio::time::Instant::now() + self.follow_wait().await;
                }
                // The laptop woke up: it is asked now, not up to half a minute
                // later (Agent, 2026-12-24: 48 to 55 s after its link stood).
                () = self.own_node_came(&mut seen) => {
                    self.follow_person_rooms().await;
                    next = next.min(tokio::time::Instant::now() + self.follow_wait().await);
                }
                () = self.follow.notified() => {
                    self.follow_person_rooms().await;
                    next = next.min(tokio::time::Instant::now() + self.follow_wait().await);
                }
                () = self.rooms.own_devices_to_be_asked() => {
                    self.follow_person_rooms().await;
                    next = next.min(tokio::time::Instant::now() + self.follow_wait().await);
                    // Asked for with every look at a contact while it waits:
                    // one pass in two seconds is enough.
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
                () = self.rooms.rooms_changed() => {
                    again = if self.tell_own_nodes().await { None } else { Some((tokio::time::Instant::now() + TELL_AGAIN[0], 1)) };
                }
            }
            // A pass another node refused or did not answer is run again
            // soon, a bounded number of times (field of the harness: the
            // first device waited five minutes for a room its person's
            // later device had founded).
            if self.follow_again.swap(false, std::sync::atomic::Ordering::Relaxed) && quick < FOLLOW_QUICK_TRIES {
                quick += 1;
                next = next.min(tokio::time::Instant::now() + FOLLOW_QUICK);
            } else if quick >= FOLLOW_QUICK_TRIES || next > tokio::time::Instant::now() + FOLLOW_QUICK {
                quick = 0;
            }
        }
    }

    /// B: apply the person's owner binding of this node (the owner's answer
    /// to `owner_binding`). A node already the person's is left as it is; a
    /// node someone else owns is left alone.
    async fn bind_node(
        &self,
        person: &str,
        answer: Result<(Status, Vec<u8>), ciris_edge::mesh::node::MeshError>,
    ) -> NodeOwner {
        let engine = &self.rooms.engine;
        let node = match engine.local_derived_key_id().await {
            Ok(n) => n,
            Err(e) => return NodeOwner::refused("add_device.node_owner_refused", format!("this node's key id: {e}")),
        };
        match crate::auth::ownership::node_owner(engine, &node).await {
            Ok(Some(o)) if o == person => {
                return NodeOwner { state: "already_owned".into(), reason_id: None, detail: None }
            }
            Ok(Some(o)) => {
                return NodeOwner {
                    state: "owned_by_another".into(),
                    reason_id: Some("add_device.node_owned_by_another"),
                    detail: Some(o),
                }
            }
            Ok(None) => {}
            Err(e) => return NodeOwner::refused("add_device.node_owner_refused", e),
        }
        // Before the binding is here, and so before any contact is: until
        // another device has named the person's rooms, this one founds none.
        self.rooms.catch_up_began(person).await;
        // Without the second one the other device is from before 0.7.10, and the
        // first is public.
        let (statement, public) = match answer {
            Ok((Status::Ok, body)) => match cde::decode(&body).ok().and_then(|v| Some((bytes_of(&v, "statement")?, bytes_of(&v, "public")))) {
                Some(st) => st,
                None => return NodeOwner::refused("add_device.node_owner_refused", String::from("the owner binding answer does not decode")),
            },
            Ok((Status::Refused(t), _)) => return NodeOwner::refused("add_device.owner_binding_unavailable", t),
            other => return NodeOwner::refused("add_device.node_owner_refused", format!("{other:?}")),
        };
        // The person's key:record: held here since the seat carried it.
        let record = match engine
            .federation_directory()
            .edition2_statements_about(ciris_verify_core::edition2::keys::KEY_RECORD_FAMILY, person)
            .await
        {
            Ok(v) => match v.into_iter().next() {
                Some(r) => r,
                None => return NodeOwner::refused("add_device.node_owner_refused", String::from("the person's key:record is not held here")),
            },
            Err(e) => return NodeOwner::refused("add_device.node_owner_refused", e),
        };
        let binding = crate::auth::ownership::SignedOwnerBinding {
            attesting_key_id: person.to_owned(),
            key_record_statement_hex: hex::encode(record),
            statement_hex: hex::encode(statement),
        };
        // Kept before this node is the person's: an announce that comes right
        // after the join finds it.
        if let Some(public) = &public {
            if let Err(e) = self.rooms.keep_announcement(&node, public).await {
                return NodeOwner::refused("add_device.node_owner_refused", format!("keep the public binding: {} {}", e.reason, e.detail));
            }
        }
        match crate::auth::ownership::apply_signed_owner_binding(
            engine,
            &node,
            if public.is_some() { "self" } else { "federation" },
            crate::gone::persist::prelude::HybridPolicy,
            &binding,
        )
        .await
        {
            Ok(a) => {
                crate::graph_config::note_owner_just_bound();
                tracing::info!(node = %node, owner = %a.responsible_user_key_id, row = %a.attestation_id,
                    "add-device: this node is now the person's (owner binding held with both statements)");
                NodeOwner { state: "bound".into(), reason_id: None, detail: Some(a.attestation_id) }
            }
            Err(e) => NodeOwner::refused("add_device.node_owner_refused", e),
        }
    }
}

/// What says that `node` is `person`'s: the statements of its owner binding held
/// here and the node's own key record, in the order to put them.
///
/// # Errors
/// The store's.
pub async fn node_rows(engine: &ciris_persist::prelude::Engine, node: &str, person: &str) -> Result<Vec<Vec<u8>>, String> {
    let dir = engine.federation_directory();
    let all = match ciris_persist::ask::hello::owner_binding_set(dir.as_ref(), &node.to_owned(), &std::collections::BTreeSet::new()).await {
        Ok(set) => set.statements.into_iter().map(|i| i.bytes).collect(),
        // On a device that was started over and added again: persist (63.8.0) finds
        // no order where the binding it puts last has been withdrawn.
        Err(ciris_persist::ask::hello::HelloError::Order(e)) => {
            tracing::debug!(node, error = %e, "add-device: the rows about this node's owner are put in order here");
            node_rows_in_order(dir.as_ref(), node).await?
        }
        Err(e) => return Err(format!("the owner binding of {node}: {e}")),
    };
    Ok(all.into_iter().filter(|st| is_node_row(st, node, person)).collect())
}

/// The key records of `node`, then its owner bindings, then what ended one of
/// them, each kind by its time.
async fn node_rows_in_order<D>(dir: &D, node: &str) -> Result<Vec<Vec<u8>>, String>
where
    D: crate::gone::persist::federation::FederationDirectory + ?Sized,
{
    let mut rows = Vec::new();
    for family in [
        ciris_verify_core::edition2::keys::KEY_RECORD_FAMILY.to_owned(),
        ciris_verify_core::namespace_match::family_id(crate::auth::ownership::OWNERSHIP_FAMILY),
    ] {
        let mut held: Vec<_> = dir
            .edition2_statements_about(&family, node)
            .await
            .map_err(|e| format!("the rows about the owner of {node}: {e}"))?
            .into_iter()
            .filter_map(|st| ciris_persist::ask::rows::decode_statement(&st).ok().map(|r| ((r.row_type == "withdraws", r.asserted_at_ms), st)))
            .collect();
        held.sort_by_key(|(k, _)| *k);
        rows.extend(held.into_iter().map(|(_, st)| st));
    }
    Ok(rows)
}

/// A's answer with both owner bindings of the new device's node.
#[must_use]
pub fn owner_binding_answer(private: &[u8], public: &[u8], person: &str) -> Vec<u8> {
    cde::encode(&crate::rooms::map(vec![("statement", b(private)), ("public", b(public)), ("person", s(person))]))
}

/// Whether `st` says that `node` is `person`'s (their statement or the node's),
/// or is the node's own key record. A room key's binding of the node is a room's
/// row and none of these.
#[must_use]
pub fn is_node_row(st: &[u8], node: &str, person: &str) -> bool {
    if crate::room_binding::in_room_binding_of(st).is_some() {
        return false;
    }
    let Ok(r) = ciris_persist::ask::rows::decode_statement(st) else { return false };
    if r.family == ciris_verify_core::edition2::keys::KEY_RECORD_FAMILY {
        return ciris_verify_core::edition2::identity_ref(&r.kid) == node && r.sub == node;
    }
    r.family == ciris_verify_core::namespace_match::family_id(crate::auth::ownership::OWNERSHIP_FAMILY)
        && r.sub == node
        && (r.iss == person || r.iss == node)
}

/// Where `carry` holds a `key:record` of `device` itself (its own key, the
/// record a repeat answer carries), if it does.
fn carried_own_record(carry: &[Vec<u8>], device: &str) -> Option<usize> {
    carry.iter().position(|st| {
        ciris_persist::ask::rows::decode_statement(st).ok().is_some_and(|r| {
            r.family == ciris_verify_core::edition2::keys::KEY_RECORD_FAMILY
                && ciris_verify_core::edition2::identity_ref(&r.kid) == device
        })
    })
}

/// The device a `key:record` statement is about, if it decodes.
fn rows_device(record: &[u8]) -> Option<String> {
    ciris_persist::ask::rows::decode_statement(record)
        .ok()
        .map(|r| ciris_verify_core::edition2::identity_ref(&r.kid))
}

/// 0.6 rev 20: whether a code shown on `link` (whose peer is `to`: its
/// destination and attributed key, as edge lists the link) belongs to this
/// node's join to `dest` / `node`. A link to anywhere else is a join this node
/// hosts; a link edge does not list (yet) is not claimed.
#[must_use]
pub fn code_is_this_joins(to: &Option<(Option<[u8; 16]>, Option<String>)>, dest: [u8; 16], node: &str) -> bool {
    match to {
        Some((Some(d), _)) => *d == dest,
        Some((None, Some(p))) => p == node,
        _ => false,
    }
}

/// Where this device's node ownership ended (B's side).
struct NodeOwner {
    state: String,
    reason_id: Option<&'static str>,
    detail: Option<String>,
}

impl NodeOwner {
    fn refused(id: &'static str, detail: impl std::fmt::Display) -> Self {
        Self { state: "refused".into(), reason_id: Some(id), detail: Some(detail.to_string()) }
    }
}

/// The id a seat refusal travels as (its own, when it is one of ours).
fn seat_reason(reason: &str) -> &'static str {
    TEXTS
        .iter()
        .map(|(i, _)| *i)
        .find(|i| *i == reason)
        .unwrap_or("add_device.seat_failed")
}

/// Edge's handler for [`JOIN_KIND`]: runs only after the owner confirmed.
pub struct JoinHandler(Arc<AddDevice>);

#[async_trait]
impl RequestHandler for JoinHandler {
    async fn handle(&self, req: IncomingRequest) -> (Status, Vec<u8>) {
        self.0.on_join(req).await
    }
}

/// Edge's handler for [`SEAT_KIND`].
pub struct SeatHandler(Arc<AddDevice>);

#[async_trait]
impl RequestHandler for SeatHandler {
    async fn handle(&self, req: IncomingRequest) -> (Status, Vec<u8>) {
        self.0.on_seat(req).await
    }
}

/// What a person's contact code names for a join.
#[derive(Debug, Clone)]
pub struct Target {
    /// The code as given.
    pub code: String,
    /// The person (identity reference).
    pub person: String,
    /// The owner's node (identity reference) and its thumbprint.
    pub node: String,
    pub node_kid: [u8; 32],
    /// The node's Reticulum destination, derived from the code's transport
    /// identity (Verify's `compute_destination_hash`, the route row's name).
    pub destination: [u8; 16],
}

/// Read a person's contact code (Verify's `FedCodeE2::decode`).
///
/// # Errors
/// An id of [`TEXTS`], with Verify's token as detail.
pub fn target_of(code: &str) -> Result<Target, (&'static str, String)> {
    use ciris_verify_core::edition2::fedcode::{FedCodeE2, FedCodeE2Error, Kind};
    use ciris_verify_core::edition2::identity_ref;
    let c = match FedCodeE2::decode(code.trim()) {
        Ok(c) => c,
        Err(FedCodeE2Error::EarlierForm) => return Err(("add_device.code_too_old", String::from("an earlier code form").into())),
        Err(e) => return Err(("add_device.malformed_code", e.token().into())),
    };
    if c.kind != Kind::User {
        return Err(("add_device.not_a_person_code", format!("{:?}", c.kind)));
    }
    let Some(n) = c.nodes.first() else {
        return Err(("add_device.code_names_no_node", String::from("no node").into()));
    };
    let aspects: Vec<String> = crate::mesh_runtime::ROW_ASPECTS.iter().map(|a| (*a).to_owned()).collect();
    let t = &n.endpoint.transport_identity;
    let destination = ciris_verify_core::transport_binding::compute_destination_hash(
        crate::mesh_runtime::ROW_APP_NAME,
        &aspects,
        &t[..32],
        &t[32..],
    )
    .ok_or(("add_device.malformed_code", String::from("the destination does not derive").to_owned()))?;
    Ok(Target {
        code: code.trim().to_owned(),
        person: identity_ref(&c.kid),
        node: identity_ref(&n.kid),
        node_kid: n.kid,
        destination,
    })
}

// ─── HTTP ──────────────────────────────────────────────────────────────────

/// The routes' state.
#[derive(Clone)]
pub struct AddDeviceRoutes {
    chat: crate::contacts_chat::ChatState,
    add: Option<Arc<AddDevice>>,
}

fn no_mesh() -> Response {
    refuse(
        StatusCode::SERVICE_UNAVAILABLE,
        "add_device.no_transport",
        "This device isn't connected to the CIRIS network right now, so it can't reach your other device. Try again in a moment.",
    )
}

fn by_id(code: StatusCode, id: &'static str, detail: impl std::fmt::Display) -> Response {
    let detail = detail.to_string();
    tracing::info!(reason = id, detail = %detail, "add-device: refused");
    (
        code,
        Json(serde_json::json!({ "error": text(id), "reason_id": id, "detail": detail })),
    )
        .into_response()
}

/// The owner (never a delegate) and the person's pen.
async fn owner_pen(st: &AddDeviceRoutes, headers: &HeaderMap) -> Result<Writer, Response> {
    let owner = crate::contacts_chat::require_owner(&st.chat, headers).await?;
    if owner.caller.actor.is_some() {
        return Err(refuse(
            StatusCode::FORBIDDEN,
            "add_device.delegated_session",
            "Only you can add a device to your identity; a delegated session can't.",
        ));
    }
    let first = crate::owner_signer_capsule::acquire(
        &st.chat.engine,
        crate::contacts_chat::bearer_of(headers),
        &owner.key_id,
        st.chat.user_seed_dir.clone(),
    )
    .await;
    // The device that held the person's first key is gone, and this is the one
    // that is left: its own key is more than half of the list, and adds alone
    // (CC 3.3.6.4). With more than one left another has to agree, which no app
    // asks for yet.
    if first.is_err() {
        if let Ok(Some(w)) = st.chat.rooms.seated_device_pen(&owner.key_id).await {
            let own = ciris_verify_core::edition2::identity_ref(&w.pen.kid);
            let live = st.chat.rooms.live_keys(&owner.key_id).await;
            if live.as_ref().is_ok_and(|live| live.len() == 1 && live.contains(&own)) {
                return Ok(w);
            }
            tracing::info!(own = %own, ?live, "add-device: this device's key alone is not enough to add one");
            // The first device is gone: "use the other one" would help nobody.
            if live.is_ok_and(|live| !live.contains(&owner.key_id)) {
                return Err(by_id(StatusCode::CONFLICT, "add_device.needs_another_device", own));
            }
        }
    }
    let capsule = first.map_err(|e| {
        refuse_detail(
            StatusCode::FORBIDDEN,
            "add_device.owner_pen_unavailable",
            "This device can't sign for you right now, so it can't add the device. Approve from the device that holds your key.",
            format!("{e:?}"),
        )
    })?;
    let w = Writer::of(capsule.local_signer_arc()).await.map_err(|e| {
        refuse_detail(
            StatusCode::FORBIDDEN,
            "add_device.owner_pen_unavailable",
            "This device can't sign for you right now, so it can't add the device. Approve from the device that holds your key.",
            e,
        )
    })?;
    if w.iss() != owner.key_id {
        return Err(refuse_detail(
            StatusCode::FORBIDDEN,
            "add_device.owner_pen_unavailable",
            "This device can't sign for you right now, so it can't add the device. Approve from the device that holds your key.",
            format!("the pen speaks for {}, not the owner {}", w.iss(), owner.key_id),
        ));
    }
    Ok(w)
}

#[derive(Debug, Deserialize, Default)]
struct OpenBody {
    #[serde(default)]
    seconds: Option<u64>,
}

/// `POST /v1/self/add-device` — the owner opens "add a device": the person's
/// contact code naming this node, for the new device.
async fn open(State(st): State<AddDeviceRoutes>, headers: HeaderMap, body: axum::body::Bytes) -> Response {
    let pen = match owner_pen(&st, &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let Some(add) = st.add.as_ref() else {
        return no_mesh();
    };
    let req: OpenBody = serde_json::from_slice(&body).unwrap_or_default();
    let (code, qr) = match add.contact_code(pen.iss()) {
        Ok(c) => c,
        Err(t) => return by_id(StatusCode::CONFLICT, "add_device.malformed_code", t),
    };
    let dur = add.open_window(req.seconds);
    tracing::info!(seconds = dur.as_secs(), "add-device: the owner opened add a device");
    Json(serde_json::json!({
        "open": true,
        "window_secs": dur.as_secs(),
        "code": code,
        "qr_payload": qr,
        "person": pen.iss(),
        "node_key_id": add.mesh.key_id(),
        "destination": hex::encode(add.mesh.destination()),
    }))
    .into_response()
}

/// `GET /v1/self/add-device` — the codes on screen and where each stands.
async fn list(State(st): State<AddDeviceRoutes>, headers: HeaderMap) -> Response {
    if let Err(r) = crate::contacts_chat::require_owner(&st.chat, &headers).await {
        return r;
    }
    let Some(add) = st.add.as_ref() else {
        return no_mesh();
    };
    let (left, rows) = add.requests();
    Json(serde_json::json!({ "open": left.is_some(), "window_secs_left": left, "requests": rows })).into_response()
}

/// `DELETE /v1/self/add-device` — close "add a device".
async fn close(State(st): State<AddDeviceRoutes>, headers: HeaderMap) -> Response {
    if let Err(r) = crate::contacts_chat::require_owner(&st.chat, &headers).await {
        return r;
    }
    let Some(add) = st.add.as_ref() else {
        return no_mesh();
    };
    add.close_window();
    Json(serde_json::json!({ "open": false })).into_response()
}

fn link_of(s: &str) -> Option<u64> {
    s.parse().ok()
}

/// `POST /v1/self/add-device/{link}/confirm` — the two screens match.
async fn confirm(State(st): State<AddDeviceRoutes>, headers: HeaderMap, AxPath(link): AxPath<String>) -> Response {
    let pen = match owner_pen(&st, &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let Some(add) = st.add.as_ref() else {
        return no_mesh();
    };
    let Some(link) = link_of(&link) else {
        return by_id(StatusCode::NOT_FOUND, "add_device.request_unknown", link);
    };
    match add.confirm(link, pen).await {
        Ok(digits) => Json(serde_json::json!({ "confirmed": true, "link": link, "digits": digits })).into_response(),
        Err((id, d)) => by_id(if id == "add_device.not_waiting" { StatusCode::CONFLICT } else { StatusCode::NOT_FOUND }, id, d),
    }
}

/// `POST /v1/self/add-device/{link}/deny` — they don't match, or no.
async fn deny(State(st): State<AddDeviceRoutes>, headers: HeaderMap, AxPath(link): AxPath<String>) -> Response {
    match crate::contacts_chat::require_owner(&st.chat, &headers).await {
        Ok(o) if o.caller.actor.is_some() => {
            return refuse(
                StatusCode::FORBIDDEN,
                "add_device.delegated_session",
                "Only you can add a device to your identity; a delegated session can't.",
            )
        }
        Ok(_) => {}
        Err(r) => return r,
    }
    let Some(add) = st.add.as_ref() else {
        return no_mesh();
    };
    let Some(link) = link_of(&link) else {
        return by_id(StatusCode::NOT_FOUND, "add_device.request_unknown", link);
    };
    match add.deny(link).await {
        Ok(()) => Json(serde_json::json!({ "denied": true, "link": link })).into_response(),
        Err((id, d)) => by_id(if id == "add_device.not_waiting" { StatusCode::CONFLICT } else { StatusCode::NOT_FOUND }, id, d),
    }
}

#[derive(Debug, Deserialize)]
struct JoinBody {
    code: String,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    device_class: Option<String>,
    /// `mesh` (default) or `contact_code`.
    #[serde(default)]
    via: Option<String>,
}

/// `POST /v1/setup/add-device` — this device asks to join the person whose
/// code it was given.
async fn join(State(st): State<AddDeviceRoutes>, body: axum::body::Bytes) -> Response {
    let Some(add) = st.add.as_ref() else {
        return no_mesh();
    };
    let req: JoinBody = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return by_id(StatusCode::BAD_REQUEST, "add_device.malformed_body", e),
    };
    let target = match target_of(&req.code) {
        Ok(t) => t,
        Err((id, d)) => return by_id(StatusCode::BAD_REQUEST, id, d),
    };
    if target.node == add.mesh.key_id() {
        return by_id(StatusCode::BAD_REQUEST, "add_device.own_node", &target.node);
    }
    let class = req.device_class.unwrap_or_else(|| crate::rooms::DEVICE_CLASS.to_owned());
    if !DEVICE_CLASSES.contains(&class.as_str()) {
        return by_id(StatusCode::BAD_REQUEST, "add_device.device_class_unknown", class);
    }
    let via_code = match req.via.as_deref() {
        None | Some("mesh") => false,
        Some("contact_code") => true,
        Some(other) => return by_id(StatusCode::BAD_REQUEST, "add_device.malformed_body", format!("via {other}")),
    };
    match add.start_join(target, class, req.label.unwrap_or_default(), via_code) {
        Ok(p) => (StatusCode::ACCEPTED, Json(p)).into_response(),
        Err(id) => by_id(StatusCode::CONFLICT, id, "a join is in flight"),
    }
}

/// `GET /v1/setup/add-device` — where this device's join stands.
async fn status(State(st): State<AddDeviceRoutes>) -> Response {
    let Some(add) = st.add.as_ref() else {
        return no_mesh();
    };
    Json(add.progress()).into_response()
}

#[derive(Deserialize)]
struct SessionBody {
    pickup: String,
}

/// `POST /v1/setup/add-device/session {pickup}` — the app that asked to join
/// collects the owner's session on this device, once the join made this node
/// the person's (`session: "waiting"` in the status). Loopback only; `pickup`
/// is the `session_pickup` the join's own answer carried. Answers what
/// `POST /v1/auth/login` answers. After the window, the owner signs in with
/// their key (`/v1/auth/owner/login`).
async fn session(State(st): State<AddDeviceRoutes>, body: axum::body::Bytes) -> Response {
    let Some(add) = st.add.as_ref() else {
        return no_mesh();
    };
    let req: SessionBody = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return by_id(StatusCode::BAD_REQUEST, "add_device.malformed_body", e),
    };
    match add.collect_session(&req.pickup) {
        Ok(wa_id) => Json(crate::auth::session::SessionGrant::issue(&wa_id, &crate::auth::roles::UserRole::SystemAdmin)).into_response(),
        Err((code, id)) => by_id(code, id, ""),
    }
}

/// `DELETE /v1/setup/add-device` — cancel this device's join.
async fn cancel(State(st): State<AddDeviceRoutes>) -> Response {
    let Some(add) = st.add.as_ref() else {
        return no_mesh();
    };
    Json(add.cancel_join()).into_response()
}

/// The routes. The new device's are loopback-only (first run, no session);
/// the owner's are owner-session gated.
pub fn router(engine: Arc<Engine>, user_seed_dir: std::path::PathBuf, rooms: RoomsHost, add: Option<Arc<AddDevice>>) -> Router {
    if let Some(a) = &add {
        a.set_seed_dir(user_seed_dir.clone());
    }
    let state = AddDeviceRoutes {
        chat: crate::contacts_chat::ChatState {
            engine,
            user_seed_dir,
            node_signer: Arc::new(crate::gone::edge::identity::LocalSigner),
            rooms,
            answers: Arc::default(),
        },
        add,
    };
    let setup = Router::new()
        .route(
            "/v1/setup/add-device",
            axum::routing::post(join).get(status).delete(cancel),
        )
        .route("/v1/setup/add-device/session", axum::routing::post(session))
        .layer(axum::middleware::from_fn(crate::auth::loopback::require_loopback))
        .with_state(state.clone());
    let owner = Router::new()
        .route(
            "/v1/self/add-device",
            axum::routing::post(open).get(list).delete(close),
        )
        .route("/v1/self/add-device/{link}/confirm", axum::routing::post(confirm))
        .route("/v1/self/add-device/{link}/deny", axum::routing::post(deny))
        .with_state(state.clone());
    setup.merge(owner).merge(crate::device_by_keyset::router(state.chat))
}

/// **Is `record` a roster key of `fed_id`, named the way CC 3.3.6.3 names one?**
/// (`CLM-self-roster-key-id`, history: CIRISServer#793) A roster key other than
/// the genesis key is `<fedID>-<fingerprint of its own Ed25519 key>`: the whole
/// fedID string as the CC 2.6.8 label, then the key's own fingerprint. A device
/// name (`device-<hex>-<fp>`, what 0.5.231 minted) or a fedID label with a
/// foreign fingerprint is refused — a key named under another identity, or
/// under nothing, is never signed into this fedID's roster.
pub fn roster_key_named_under(fed_id: &str, record: &SignedKeyRecord) -> Result<(), String> {
    use base64::Engine as _;
    let ed = base64::engine::general_purpose::STANDARD
        .decode(&record.record.pubkey_ed25519_base64)
        .map_err(|e| format!("the roster key's Ed25519 key is not base64: {e}"))?;
    let want = ciris_persist::federation::key_id::derive_key_id(fed_id, &ed);
    if record.record.key_id != want {
        return Err(format!(
            "a roster key of {fed_id} must be named {want:?} (the fedID, then its own Ed25519 \
             fingerprint — CC 3.3.6.3); this request names {:?}",
            record.record.key_id
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_id_has_one_english_text() {
        let mut seen = std::collections::BTreeSet::new();
        for (id, t) in TEXTS {
            assert!(id.starts_with("add_device."), "{id}");
            assert!(seen.insert(*id), "{id} twice");
            assert!(t.contains(' '), "{id} has English");
        }
        assert_eq!(edge_reason("mesh_pairing_denied"), "add_device.denied");
        assert_eq!(edge_reason("mesh_pairing_expired"), "add_device.expired");
        assert_eq!(edge_reason("add_device.join_pending"), "add_device.join_pending");
        assert_eq!(edge_reason("mesh_request_rate_key"), "add_device.refused");
    }

    #[test]
    fn a_contact_is_owed_this_devices_binding_until_a_row_states_it() {
        use ciris_persist::federation::edition2::contact::DialHints;
        let now = 10_000_000;
        let hint = |node: &str, identity: Option<&str>, at: i64| DialHints {
            node: node.into(),
            transport_identity: vec![0; 64],
            hints: Vec::new(),
            identity: identity.map(str::to_owned),
            kind: None,
            recorded_at_ms: at,
        };
        let hints = [
            hint("n1", Some("bob"), 0),
            hint("n2", Some("bob"), 0),
            hint("n3", Some("carol"), 0),
            hint("n4", None, 0),
            hint("n5", Some("me"), 0),
            hint("n6", Some("dave"), now - 1_000),
        ];
        let stated = std::collections::BTreeSet::from(["carol".to_owned()]);
        let none = std::collections::BTreeSet::new();
        let adding = std::collections::BTreeSet::from(["dave".to_owned()]);
        assert_eq!(
            contacts_unaddressed(&hints, &stated, "me", &adding),
            vec![("bob".to_owned(), "n1".to_owned())],
            "one ask a person; not the one a row states, a bare node, myself, or one a request here is adding now"
        );
        // CIRISServer#1086: dave's hint record was written a second ago (edge
        // writes it again at every dial by the code), and no request here is
        // adding him. He is owed: when the record was written decides nothing.
        assert_eq!(
            contacts_unaddressed(&hints, &stated, "me", &none),
            vec![("bob".to_owned(), "n1".to_owned()), ("dave".to_owned(), "n6".to_owned())],
            "a contact whose hint was just re-recorded by a re-dial is owed at once"
        );
    }

    #[test]
    fn a_contact_being_added_here_settles_for_its_time_and_no_longer() {
        let me = "settling-test-contact";
        let t0 = Instant::now();
        assert!(!contacts_settling(t0).contains(me));
        note_contact_added(me);
        assert!(contacts_settling(Instant::now()).contains(me), "the add's own request addresses the rows");
        let after = Instant::now() + CONTACT_SETTLES;
        assert!(!contacts_settling(after).contains(me), "after its time the catch-up asks");
        assert!(!contacts_settling(Instant::now()).contains(me), "and the note is gone");
        // An add that did not address the rows is forgotten at once.
        let other = "urn:test:1020-not-addressed";
        note_contact_added(other);
        assert!(contacts_settling(Instant::now()).contains(other));
        forget_contact_added(other);
        assert!(!contacts_settling(Instant::now()).contains(other), "the next catch-up pass addresses it");
    }

    /// A contact brings the next pass at once, and the catch-up still works a
    /// fifth of the time at most; a long pass does not put off the timer's.
    #[test]
    fn the_catch_up_rests_after_every_pass() {
        assert_eq!(owed_rest(Duration::ZERO), OWED_REST);
        assert_eq!(owed_rest(Duration::from_millis(500)), Duration::from_secs(2));
        assert_eq!(owed_rest(Duration::from_secs(60)), OWED_EVERY);
    }

    #[test]
    fn a_contact_is_asked_about_less_and_less_often() {
        assert_eq!(contact_ask_wait(1), CONTACT_ASK_AGAIN);
        assert_eq!(contact_ask_wait(2), CONTACT_ASK_AGAIN * 2);
        assert_eq!(contact_ask_wait(7), CONTACT_ASK_MAX);
        assert_eq!(contact_ask_wait(u32::MAX), CONTACT_ASK_MAX);
    }

    /// CIRISServer#956: an end the person stated after this device's latest
    /// acceptance ends the contact here; an end at or before it was answered
    /// by that acceptance (an add again after a removal); no end, nothing.
    #[test]
    fn a_contact_ends_here_only_when_ended_after_this_devices_acceptance() {
        let ends: BTreeMap<String, u64> = [("urn:bob".to_owned(), 5_000u64)].into_iter().collect();
        assert_eq!(contact_ended_after(&ends, "urn:bob", 4_000), Some(5_000), "ended after the acceptance");
        assert_eq!(contact_ended_after(&ends, "urn:bob", 5_000), None, "an end at the acceptance instant is answered by it");
        assert_eq!(contact_ended_after(&ends, "urn:bob", 6_000), None, "accepted again after the end");
        assert_eq!(contact_ended_after(&ends, "urn:carol", 1), None, "never ended");
    }

    /// CIRISServer#1020 point 3, #1040: an accepted contact with no addressed
    /// binding from this node is said once when that starts and once when it
    /// ends, never at every pass.
    #[test]
    fn an_unaddressed_contact_is_said_once_per_change() {
        let set = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<std::collections::BTreeSet<String>>();
        let no = Vec::<String>::new;
        let mut last = std::collections::BTreeSet::new();
        assert_eq!(unaddressed_changes(&mut last, set(&["urn:bob"])), (vec!["urn:bob".to_owned()], no()));
        assert_eq!(unaddressed_changes(&mut last, set(&["urn:bob"])), (no(), no()), "the next pass says nothing");
        assert_eq!(
            unaddressed_changes(&mut last, set(&["urn:bob", "urn:carol"])),
            (vec!["urn:carol".to_owned()], no())
        );
        assert_eq!(unaddressed_changes(&mut last, set(&["urn:carol"])), (no(), vec!["urn:bob".to_owned()]), "bob is addressed now");
        assert_eq!(unaddressed_changes(&mut last, set(&[])), (no(), vec!["urn:carol".to_owned()]));
        assert_eq!(unaddressed_changes(&mut last, set(&[])), (no(), no()));
    }

    #[test]
    fn a_code_is_this_joins_only_on_the_link_to_the_owners_node() {
        let a = [7u8; 16];
        let node = "urn:a";
        assert!(code_is_this_joins(&Some((Some(a), None)), a, node));
        assert!(!code_is_this_joins(&Some((Some([8; 16]), Some("urn:c".into()))), a, node), "a hosted join");
        assert!(code_is_this_joins(&Some((None, Some(node.into()))), a, node));
        assert!(!code_is_this_joins(&Some((None, Some("urn:c".into()))), a, node));
        assert!(!code_is_this_joins(&Some((None, None)), a, node), "a link nobody names is not claimed");
    }

    fn held(digits: &str) -> Code {
        Code { digits: digits.into(), words: Vec::new(), at: Instant::now(), state: Shown::Held }
    }

    #[test]
    fn a_new_join_on_a_link_whose_join_was_decided_is_shown() {
        // CIRISServer#996: the retry came on the link the denied (or the
        // unanswered) first request came on, and the old row hid it.
        for decided in [
            Shown::Denied,
            Shown::Expired,
            Shown::Gone,
            Shown::Confirmed,
            Shown::AwaitingVoice { device_key_id: "urn:d".into() },
            Shown::Seated { device_key_id: "urn:d".into() },
            Shown::Failed { reason_id: "add_device.seat_failed".into(), detail: String::new() },
        ] {
            let mut st = HostState::default();
            st.codes.insert(4, Code { state: decided.clone(), ..held("111111") });
            st.hold(4, held("222222"));
            let row = &st.codes[&4];
            assert_eq!(row.state, Shown::Held, "after {decided:?}");
            assert_eq!(row.digits, "222222", "after {decided:?}");
        }
        // A row still held is the same join: kept, with its first time.
        let mut st = HostState::default();
        st.codes.insert(4, held("111111"));
        st.hold(4, held("222222"));
        assert_eq!(st.codes[&4].digits, "111111");
    }

    #[test]
    fn a_decision_by_the_link_the_owner_was_shown_finds_a_moved_code() {
        // CIRISServer#1080: the code moved 3 -> 5 -> 9 after the owner read it.
        let mut st = HostState::default();
        st.codes.insert(9, held("333333"));
        st.note_moved(3, 5);
        st.note_moved(5, 9);
        assert_eq!(st.current(3), 9);
        assert_eq!(st.current(5), 9);
        assert_eq!(st.current(9), 9, "a link with a code is its own");
        assert_eq!(st.current(4), 4, "a link nobody moved is itself");
        // A loop is not followed for ever.
        st.note_moved(20, 21);
        st.note_moved(21, 20);
        assert!(matches!(st.current(20), 20 | 21));
        // Bounded.
        for i in 0..(MOVED_CAP as u64 * 2) {
            st.note_moved(1_000 + i, 2_000 + i);
        }
        assert_eq!(st.moved.len(), MOVED_CAP);
    }

    #[test]
    fn a_code_that_is_not_a_person_code_is_refused_by_name() {
        assert_eq!(target_of("not a code").unwrap_err().0, "add_device.malformed_code");
    }
}

/// The variant name of an owed duty (`OwedAct`), without its fields.
fn owed_act_name(act: &ciris_persist::ask::owed::OwedAct) -> String {
    let d = format!("{act:?}");
    d.split(|c: char| c == ' ' || c == '{' || c == '(').next().unwrap_or_default().to_owned()
}

#[cfg(test)]
mod owed_act_name_tests {
    #[test]
    fn an_owed_duty_is_named_without_its_fields() {
        let act = ciris_persist::ask::owed::OwedAct::InvitationSeal {
            proposal: ciris_persist::federation::edition2::names::RowId([7; 32]),
            invitee: "urn:x".into(),
            device: "urn:y".into(),
        };
        assert_eq!(super::owed_act_name(&act), "InvitationSeal");
    }
}
