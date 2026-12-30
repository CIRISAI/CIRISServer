//! 0.7.7: what a connect request does in the rooms (`crate::connect_requests`
//! keeps the requests and decides when a try is made).
//!
//! - **The room of two** ([`RoomsHost::found_for_pair`]): the pair is written
//!   down before any row of its room exists, so no moment at which the work can
//!   end leaves a room nobody knows of. (Until 0.7.6 the pair was remembered
//!   after the founding; a call given up in between left such a room, and the
//!   next try founded another.)
//! - **The other person's key** ([`RoomsHost::look_for_keys`]): the nodes that
//!   may hold their rows are asked, each answer is kept, and the search ends
//!   when a key READS here. "A node offered the rows" is not "the rows are
//!   here": on a busy phone the offered rows can take minutes to land, or be
//!   dropped on the way (the field, December 2026).
//! - **The sealed invitation** ([`RoomsHost::send_connect`]), with the request's
//!   id inside, and what became of it ([`RoomsHost::envelope_state`]).
//! - **The receiving side** ([`RoomsHost::hold_invitation`]): every invitation
//!   that arrives leaves a line when it arrives, and one that says it is shown,
//!   or is not and why.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use ciris_edge::mesh::frame::Status;
use ciris_edge::mesh::person_rows::{PersonFetch, PERSON_ROWS_REASK_MS};
use ciris_persist::federation::edition2::verdict::{row_state, RowState};
use ciris_verify_core::namespace_match::family_id;

use super::{
    bytes_of, first_statement, InviterProof, identity_ref_thumbprint, kem_mark, now_ms, own_keys, ref_of, row_hex, rows, seats, store,
    text_of, MailHost as _, PeerRef, Refusal, RoomView, RoomsHost, RowId, Value, Voices, Writer,
    CHAT_DIMENSION, ENVELOPE_INVALID, ENVELOPE_RATE_LIMITED, FILE_DIMENSION, INVITEE_ROWS_WAIT, INVITE_FETCH_WAIT,
    INVITE_TTL_S, PROPOSAL_TTL_MS,
};
use super::one_chat::Choice;
use crate::connect_requests::{self as requests, reason, Answer, Arrival, Kind, NodeAnswer, Record, Stage, Who};
use crate::mesh_runtime::FetchFailed;

/// The founding name of a room of two (`POST /v1/chat`). Nobody chose it.
pub const PAIR_ROOM_NAME: &str = "chat";
/// The most `in` entries kept: anybody can seal an invitation to a person whose
/// key they know, and claim any inviter in it.
const ARRIVALS_KEPT: usize = 200;
/// The least time between two questions about one person to one node. Edge
/// answers a repeat within it by itself, with "0 offered", which says nothing
/// about what that node holds.
const ASK_AGAIN_AFTER: Duration = Duration::from_millis(PERSON_ROWS_REASK_MS);
/// How long after a fetch the log says what became of the offered rows.
const ROWS_SAID_AFTER: Duration = Duration::from_secs(10);
/// The most held rows about one person that are counted, and the most of their
/// nodes whose rows are.
const ROWS_LOOKED: usize = 256;
const NODES_LOOKED: usize = 8;
/// The most lines about rows that are here and do not count yet.
const ROWS_SAID: usize = 10;
/// Why offered rows do not read here when the store refused none: they are not
/// here yet.
const NOT_LANDED_YET: &str = "not_landed_yet";
/// How long a node's answer about a person is still shown while it is asked
/// again.
const ANSWER_STANDS: Duration = Duration::from_secs(600);
/// The most answers kept in memory.
const ANSWERS_KEPT: usize = 2_048;
/// How long "this room holds no message" stands before it is read again.
const WORDS_STAND: Duration = Duration::from_secs(10);

/// Whether `id` names a person an invitation can be addressed to.
#[must_use]
pub fn person_id_reads(id: &str) -> bool {
    identity_ref_thumbprint(id).is_some()
}

/// Where the room of two with somebody stands on this device.
pub(crate) enum PairState {
    /// None, or one this person is no longer in.
    None,
    /// This person's, with only them in it.
    Open(RoomView),
    /// Both are in it.
    Seated(RoomView),
    /// The other's, accepted here; this person's seat is on its way.
    Seating(String),
}

/// What became of the envelopes an invitation left in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EnvelopeState {
    /// A node of the invitee took one (edge `SendOutcome::Delivered`: "the
    /// recipient's node took it").
    Delivered,
    /// A mail node took one (edge `SendOutcome::Held`: "a forwarder holds it or
    /// passed it on"; edge tells the sender no more than that).
    Held,
    /// Still on its way: edge has it, or the outbox hands it over again.
    UnderWay,
    /// Nothing here knows it any more.
    Gone,
}

/// The envelopes an invitation left in.
pub(crate) struct ConnectSent {
    /// The signed proposal it carries (row id, hex).
    pub(crate) proposal: String,
    /// One per device key it was sealed to.
    pub(crate) envelopes: Vec<String>,
}

/// The rows held about a person here, whether they count yet or not.
#[derive(Default)]
struct RowsHere {
    /// Each row: its family, and how many signed statements of it are held.
    rows: BTreeMap<RowId, (String, usize)>,
    key_record: bool,
    /// The nodes an owner binding by the person names.
    nodes: BTreeSet<String>,
}

/// What this node holds about a person, as an invitation needs it.
#[derive(Default)]
struct PersonRows {
    key_record: bool,
    owner_bindings: usize,
    devices: usize,
    keys: Vec<Vec<u8>>,
    /// Why persist cannot read their devices: its token and its words.
    why: Option<(&'static str, String)>,
}

/// What one node had to offer about a person.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Offer {
    /// It named rows: how many are not here, and how many are.
    Rows(u32, u32),
    /// Edge answered in its place: that node is being asked, or was within the
    /// last minute.
    Repeat,
    /// No rows, or no answer.
    Nothing,
}

impl Offer {
    pub(super) fn of(a: &PersonFetch) -> Self {
        match a {
            PersonFetch::Fetched { pages: 0, .. } => Self::Repeat,
            PersonFetch::Fetched { offered, already_held, .. } => Self::Rows(*offered, *already_held),
            PersonFetch::NotReachableWithoutCode | PersonFetch::NoSession => Self::Nothing,
        }
    }
}

/// What asking the nodes about a person came to.
pub(super) struct AskedAbout {
    /// What each answered, in words.
    pub(super) said: String,
    /// Rows may still land: some were offered, now or within the last minute.
    pub(super) may_land: bool,
}

/// What a search for a person's keys came to.
pub(crate) struct KeyLook {
    /// The keys an invitation can be sealed to, each once.
    pub(crate) keys: Vec<Vec<u8>>,
    /// What each node answered.
    pub(crate) answers: Vec<NodeAnswer>,
    /// The same in words, for the refusal's detail.
    pub(crate) detail: String,
}

/// Whether an invitation that arrived is held ([`RoomsHost::hold_invitation`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Shown {
    /// Held, and in the list.
    Yes,
    /// Held; it cannot be answered yet (a reason of `connect_requests`).
    Waits(&'static str),
    /// Not held (a reason of `connect_requests`).
    No(&'static str),
}

/// Persist's own refusal to read, as a token.
fn why_token(e: &seats::AskError) -> &'static str {
    match e {
        // Not a refusal: rows it needs are not here.
        seats::AskError::Waiting { .. } => NOT_LANDED_YET,
        seats::AskError::Undecided { .. } | seats::AskError::UndecidedAt { .. } => "undecided",
        seats::AskError::Present { .. } => "unreadable_row",
        seats::AskError::Directory(_) | seats::AskError::Gather(_) => "store_error",
        _ => "not_decided",
    }
}

// ─── The sealed store ───────────────────────────────────────────────────────

/// Where a request is kept.
fn connect_at(r: &Record) -> String {
    match r.kind {
        Kind::Connect => format!("connect/{}/{}", r.owner, r.key_id),
        Kind::Rows => format!("connect_rows/{}/{}", r.owner, r.key_id),
    }
}

/// The mark that this person's rows for a contact went to them.
fn rows_went(person: &str, contact: &str) -> String {
    format!("contact_rows_went/{person}/{contact}")
}

impl Voices {
    async fn put_connect(&self, r: &Record) -> Result<()> {
        self.kv.put(connect_at(r).as_bytes(), &serde_json::to_vec(r)?).await.map_err(|e| anyhow!("{e}"))
    }

    async fn drop_connect(&self, r: &Record) -> Result<()> {
        self.kv.delete(connect_at(r).as_bytes()).await.map_err(|e| anyhow!("{e}"))
    }

    async fn connects(&self) -> Result<Vec<Record>> {
        let mut out = Vec::new();
        for prefix in ["connect/", "connect_rows/"] {
            let rows = self.kv.list(prefix.as_bytes()).await.map_err(|e| anyhow!("{e}"))?;
            out.extend(rows.into_iter().filter_map(|(_, v)| serde_json::from_slice::<Record>(&v).ok()));
        }
        Ok(out)
    }

    async fn put_arrival(&self, a: &Arrival) -> Result<()> {
        self.kv
            .put(format!("connect_in/{}/{}", a.owner, a.room).as_bytes(), &serde_json::to_vec(a)?)
            .await
            .map_err(|e| anyhow!("{e}"))
    }

    async fn arrival(&self, owner: &str, room: &str) -> Result<Option<Arrival>> {
        let v = self.kv.get(format!("connect_in/{owner}/{room}").as_bytes()).await.map_err(|e| anyhow!("{e}"))?;
        Ok(v.and_then(|v| serde_json::from_slice(&v).ok()))
    }

    async fn arrivals(&self, owner: &str) -> Result<Vec<Arrival>> {
        let rows = self.kv.list(format!("connect_in/{owner}/").as_bytes()).await.map_err(|e| anyhow!("{e}"))?;
        Ok(rows.into_iter().filter_map(|(_, v)| serde_json::from_slice(&v).ok()).collect())
    }

    async fn drop_arrival(&self, a: &Arrival) -> Result<()> {
        self.kv
            .delete(format!("connect_in/{}/{}", a.owner, a.room).as_bytes())
            .await
            .map_err(|e| anyhow!("{e}"))
            .map(|_| ())
    }

}

impl RoomsHost {
    /// Keep a request (before its work, and at every change).
    ///
    /// # Errors
    /// The sealed store.
    pub(crate) async fn keep_connect(&self, r: &Record) -> Result<(), Refusal> {
        self.voices().await?.put_connect(r).await.map_err(store)
    }

    /// Forget a request that is done.
    ///
    /// # Errors
    /// The sealed store.
    pub(crate) async fn forget_connect(&self, r: &Record) -> Result<(), Refusal> {
        self.voices().await?.drop_connect(r).await.map_err(store)
    }

    /// Every request kept here.
    ///
    /// # Errors
    /// The sealed store.
    pub(crate) async fn kept_connects(&self) -> Result<Vec<Record>, Refusal> {
        self.voices().await?.connects().await.map_err(store)
    }

    // ─── The room of two ────────────────────────────────────────────────────

    /// **Found the room of two of `person` with `other`.** The pair is in the
    /// sealed store before the first row of the room is signed: whoever stops
    /// at any moment after that leaves either no room, or a room this device
    /// knows as theirs with `other`, which the next try takes up.
    ///
    /// # Errors
    /// As [`RoomsHost::found`].
    pub async fn found_for_pair(&self, person: &Writer, other: &str) -> Result<RoomView, Refusal> {
        self.found_with(person, PAIR_ROOM_NAME, true, Some(other)).await
    }

    /// Where `owner`'s room of two with `other` stands on this device.
    ///
    /// # Errors
    /// The sealed store, or the room's rows cannot be decided yet: not the same
    /// as "there is none", which would found a second room.
    pub(crate) async fn pair_state(&self, owner: &str, other: &str) -> Result<PairState, Refusal> {
        let pair = self.pair(owner, other).await?;
        // Nobody moderates the room of the two any more: whoever opens the chat
        // to write goes on in a new one (CIRISServer#1126).
        let locked = pair.is_locked();
        match (&pair.choice, pair.write_room()) {
            _ if locked && pair.unproven.is_none() => {}
            (Choice::Chat { .. }, Some(room)) => return Ok(PairState::Seated(room.clone())),
            // An own device sits in it with them; the rows are on their way.
            (Choice::Chat { id, .. }, None) => return Ok(PairState::Seating(id.clone())),
            // Somebody in a room of the two is not known here yet: no other
            // room is founded or invited into, or it would stay the chat.
            _ if pair.unproven.is_some() => {
                let why = crate::connect_requests::reason::SOMEONE_UNPROVEN;
                return Err(super::said(503, why, crate::connect_requests::words(why), "a voice in a room of two is not proven yet"));
            }
            (Choice::Half { .. } | Choice::None, _) => {}
        }
        // Theirs, accepted here: this person's seat is on its way. Before a
        // half-open room of this person's own, or the request went on inviting
        // them into that one.
        for r in pair.rooms.iter().filter(|r| !r.facts.locked) {
            if self.seating(&r.facts.id, owner).await.unwrap_or(false) {
                return Ok(PairState::Seating(r.facts.id.clone()));
            }
        }
        if let (Choice::Half { .. }, Some(room), false) = (&pair.choice, pair.write_room(), locked) {
            return Ok(PairState::Open(room.clone()));
        }
        if pair.undecided {
            return Err(super::said(
                503,
                "community.undecided", "The room has no member list yet.",
                "a room of two with this person does not read yet; no other is opened meanwhile",
            ));
        }
        Ok(PairState::None)
    }

    /// **Give a room of two founded earlier what its founding left out** when
    /// the work stopped half way (a phone in the field, December 2026): this
    /// node's in-room owner binding, without which the other's answer may not
    /// find this node. Done before anything is sent, so the remembered room is
    /// used and no further one is founded. Best effort: what is still missing is
    /// written with the invitation, or at the next try.
    pub(crate) async fn complete_pair_room(&self, room: &RoomView, person: &Writer, id: &str, other: &str) {
        let done = async {
            let (_, voice) = self.writer_in(room, person).await?;
            let Some(voice) = voice else { return Ok(false) };
            if self.voices().await?.in_room(&room.group).await.map_err(store)?.is_some() {
                return Ok(false);
            }
            self.ensure_in_room_binding(&voice).await?;
            Ok::<bool, Refusal>(true)
        }
        .await;
        match done {
            Ok(false) => {}
            Ok(true) => requests::say_out(
                id,
                other,
                &format!("room {}, begun earlier and never finished, is finished now and used", requests::short(&room.group)),
            ),
            Err(r) => requests::say_out(
                id,
                other,
                &format!("room {}, begun earlier, is used, and could not be finished yet: {r}", requests::short(&room.group)),
            ),
        }
    }

    /// Read the mail before a room is founded, when there is some: the other's
    /// invitation may be in it. A mail loop that runs has read what came, so
    /// this waits for nothing then; with none (a bare engine) the mail is read
    /// here. Never dropped half way: mail taken out of the inbox and not acted
    /// on is lost, which is what a caller who went away used to do to it.
    pub(crate) async fn read_waiting_mail(&self, person: &Writer) {
        let read = if crate::room_mail::running() {
            if !self.inbox.has_unread() {
                return;
            }
            // A pass that runs reads it; a short wait for that, then on.
            match tokio::time::timeout(Duration::from_secs(3), self.mail_lock.lock()).await {
                Ok(_held) => self.mail_pass_held(person, Duration::ZERO).await.map(|_| ()),
                Err(_) => return,
            }
        } else {
            self.read_mail_if_idle(person).await.map(|_| ())
        };
        if let Err(e) = read {
            tracing::info!(error = %e, "connect requests: mail not read");
        }
    }

    /// Whether this device must not sign by itself now, for `person` in `group`
    /// (or for a room not founded yet): another device of theirs asked to
    /// remove it, and every row nobody pressed for would start that request's
    /// day again (`device_removal`). `Some(why)` while it must not.
    pub(crate) async fn quiet_now(&self, person: &str, group: Option<&str>) -> Option<String> {
        if let Some(g) = group {
            return self.silent_in(g).await;
        }
        let key = self.own_device_key(person).await.ok().flatten()?;
        match self.engine.may_sign_by_itself(&key).await {
            Ok(ciris_persist::Silence::Free) => None,
            Ok(_) => Some("a request to remove this device is open".to_owned()),
            Err(e) => Some(format!("may_sign_by_itself: {e}")),
        }
    }

    // ─── Whose this node is, said to a contact's node ───────────────────────

    /// Tell a contact's node, which their code named, that this node is its
    /// owner's: this node's owner binding addressed to that contact, both voices.
    ///
    /// Two people who are not announced need it. Each one's keys are given only
    /// to a node that is known to be a contact's, and what says so is a row
    /// addressed to that contact, sealed to a key of theirs: each waited for the
    /// other's, and nobody who had chosen "only people I add" could be added for
    /// certain (2026-12-27: 2 of 12 on 0.7.9). The row is for this contact alone,
    /// and goes to nobody but the node their own code names.
    pub(super) async fn say_whose_node_this_is(&self, mesh: &crate::mesh_runtime::MeshRuntime, contact: &str, node: &str) -> Result<bool, FetchFailed> {
        let rows = self.binding_addressed_to(mesh.key_id(), contact).await;
        for st in &rows {
            if let Status::Refused(why) = mesh.request_of_node(node, CONTACT_NODE_KIND, st.clone(), CONTACT_NODE_WAIT).await? {
                // From before 0.7.10: it knows no such request.
                tracing::debug!(node = %node, why = %why, "contacts: the contact's node takes no word on whose node this is");
                return Ok(false);
            }
        }
        Ok(!rows.is_empty())
    }

    /// The statements of `node`'s owner binding that are addressed to `contact`.
    async fn binding_addressed_to(&self, node: &str, contact: &str) -> Vec<Vec<u8>> {
        let dir = self.engine.federation_directory();
        let own = family_id(crate::auth::ownership::OWNERSHIP_FAMILY);
        let mut out = Vec::new();
        for id in rows::rows_about_in_family(dir.as_ref(), &own, node).await.unwrap_or_default() {
            let held = dir.edition2_voices(&id).await.unwrap_or_default();
            out.extend(held.into_iter().filter(|st| addressed_binding_of(st).is_some_and(|b| b.contact == contact)));
        }
        out
    }

    /// A node says whose it is ([`Self::say_whose_node_this_is`]). Taken only
    /// about the sending node itself, addressed to this node's owner, and from a
    /// person the owner has added by a code that names that very node. The answer
    /// is the same whatever became of it, so that nobody learns from it whether
    /// they were added.
    async fn on_contact_node(&self, me: &str, sender: &str, st: &[u8]) {
        let Some(b) = addressed_binding_of(st) else { return };
        if b.node != sender {
            return;
        }
        let Ok(Some(owner)) = crate::auth::ownership::node_owner(&self.engine, me).await else { return };
        if b.contact != owner || b.person == owner {
            return;
        }
        let dir = self.engine.federation_directory();
        let hints = ciris_persist::federation::edition2::contact::list_dial_hints(dir.as_ref()).await.unwrap_or_default();
        let added = hints.iter().any(|h| h.identity.as_deref() == Some(b.person.as_str()) && h.node == sender);
        let removed = match self.voices().await {
            Ok(v) => v.contact_removed(&owner, &b.person).await.unwrap_or(true),
            Err(_) => true,
        };
        if !added || removed {
            tracing::debug!(node = %sender, "contacts: a node said whose it is, and its owner is nobody this node's owner has added by it");
            return;
        }
        match self.take_node_row(st).await {
            Ok(()) => tracing::info!(target: requests::LOG_TARGET, "contacts: the node {} says it is the contact's, as their code did", ten_of(sender)),
            Err(r) => tracing::info!(target: requests::LOG_TARGET, "contacts: what the node {} said of its owner was not kept: {r}", ten_of(sender)),
        }
    }

    // ─── The other person's keys ────────────────────────────────────────────

    /// Put rows a caller gave (hex) through this node's door.
    pub(crate) async fn put_introduction(&self, rows_hex: &[String]) {
        for h in rows_hex {
            match hex::decode(h.trim()) {
                Ok(st) => {
                    self.admit_carried(&st, "the invitee's introduction row").await;
                }
                Err(e) => tracing::info!(error = %e, "connect requests: an introduction row is not hex; it is left out"),
            }
        }
    }

    /// The keys of `person`'s live devices an invitation is sealed to, as this
    /// store reads them, and how many devices there are.
    async fn invite_keys(&self, person: &str) -> Result<(Vec<Vec<u8>>, usize), seats::AskError> {
        let dir = self.engine.federation_directory();
        let mine = own_keys();
        let devices = seats::devices_of(dir.as_ref(), &person.to_owned(), false, seats::Reader::of_keys(mine.as_ref())).await?;
        let known = devices.iter().filter(|d| d.occurrence_row.is_some()).count();
        let mut keys: Vec<Vec<u8>> = devices.into_iter().filter_map(|d| d.room_binding_xwing_pubkey).collect();
        keys.sort();
        keys.dedup();
        Ok((keys, known))
    }

    /// Whether an invitation could be sealed to `person` now.
    pub(crate) async fn has_invite_key(&self, person: &str) -> bool {
        self.invite_keys(person).await.is_ok_and(|(k, _)| !k.is_empty())
    }

    /// The rows held about `person` and the nodes their bindings name, by the
    /// store's own indexes (never a walk over what is held). A row that waits
    /// for another is among them: it did land.
    async fn rows_here(&self, person: &str) -> RowsHere {
        let dir = self.engine.federation_directory();
        let (key, own) = (family_id("key:record"), family_id(crate::auth::ownership::OWNERSHIP_FAMILY));
        let route = family_id(ciris_persist::federation::edition2::occurrence::OCCURRENCE_FAMILY);
        let mut out = RowsHere::default();
        let mut ids: BTreeSet<RowId> =
            rows::rows_by_signer(dir.as_ref(), person).await.unwrap_or_default().into_iter().collect();
        ids.extend(rows::rows_about(dir.as_ref(), person).await.unwrap_or_default());
        for theirs in [true, false] {
            if !theirs {
                // Then the key and the route of each node they named.
                ids.clear();
                for node in out.nodes.iter().take(NODES_LOOKED) {
                    for f in [&key, &route] {
                        ids.extend(rows::rows_about_in_family(dir.as_ref(), f, node).await.unwrap_or_default());
                    }
                }
            }
            for id in &ids {
                if out.rows.len() >= ROWS_LOOKED {
                    break;
                }
                if out.rows.contains_key(id) {
                    continue;
                }
                let Ok(held) = dir.edition2_voices(id).await else { continue };
                let Some(row) = held.iter().find_map(|st| rows::decode_statement(st).ok()) else { continue };
                out.key_record |= row.sub == person && row.family == key;
                if row.family == own && row.sub != person {
                    out.nodes.insert(row.sub.clone());
                }
                out.rows.insert(*id, (row.family, held.len()));
            }
        }
        out
    }

    /// How many signed statements are held about `person`: what an offer counts
    /// in, too.
    pub(super) async fn statements_about(&self, person: &str) -> usize {
        self.rows_here(person).await.rows.values().map(|(_, n)| n).sum()
    }

    /// What this node holds about `person` now.
    async fn person_rows(&self, person: &str) -> PersonRows {
        let here = self.rows_here(person).await;
        let mut out =
            PersonRows { key_record: here.key_record, owner_bindings: here.nodes.len(), ..PersonRows::default() };
        match self.invite_keys(person).await {
            Ok((keys, devices)) => (out.keys, out.devices) = (keys, devices),
            Err(e) => out.why = Some((why_token(&e), e.to_string())),
        }
        out
    }

    /// Which of `nodes` are asked about `person` now, and which are left out
    /// because they were asked less than a minute ago ([`ASK_AGAIN_AFTER`]). The
    /// first are noted as asked.
    pub(super) fn turns_to_ask(&self, person: &str, nodes: Vec<String>, sparing: bool) -> (Vec<String>, Vec<String>) {
        let now = Instant::now();
        let mut asks = requests::lock(&self.connect.asks);
        if asks.len() >= ANSWERS_KEPT {
            asks.retain(|_, (at, _)| now.duration_since(*at) < ASK_AGAIN_AFTER);
        }
        let (ask, leave): (Vec<String>, Vec<String>) = nodes
            .into_iter()
            .partition(|n| may_ask(asks.get(&(person.to_owned(), n.clone())).copied(), now, sparing));
        for n in &ask {
            asks.insert((person.to_owned(), n.clone()), (now, false));
        }
        (ask, leave)
    }

    /// How long until one of the nodes that were asked about `person` may be
    /// asked again; zero when one may be now, or none was asked.
    pub(crate) fn may_ask_in(&self, person: &str) -> Duration {
        let nodes = self.connect.answers_about(person);
        let asks = requests::lock(&self.connect.asks);
        nodes
            .iter()
            .map(|a| {
                asks.get(&(person.to_owned(), a.node.clone()))
                    .map_or(Duration::ZERO, |(at, _)| ASK_AGAIN_AFTER.saturating_sub(at.elapsed()))
            })
            .min()
            .unwrap_or_default()
    }

    /// What the asked nodes' answers come to, and the line about it ten seconds
    /// from now. `left_out`: nodes not asked, whose last answer stands. `None`:
    /// there was nobody to ask.
    pub(super) fn asked_about(
        &self,
        person: &str,
        label: &str,
        answers: Vec<(String, Offer)>,
        left_out: &[String],
        before: usize,
        counts: BTreeMap<String, u64>,
    ) -> Option<AskedAbout> {
        let (mut offered, mut had) = (0u32, 0u32);
        for (_, o) in &answers {
            if let Offer::Rows(new, held) = o {
                (offered, had) = (offered.saturating_add(*new), had.saturating_add(*held));
            }
        }
        if offered > 0 || had > 0 {
            self.say_rows_later(label, person, offered, had, before, counts);
        }
        let standing = {
            let all = requests::lock(&self.connect.answers);
            left_out.iter().any(|n| {
                all.get(&(person.to_owned(), n.clone())).is_some_and(|(a, at)| {
                    at.elapsed() < ASK_AGAIN_AFTER && (a.offered > 0 || a.answer == Answer::NoAnswer)
                })
            })
        };
        let may_land = offered > 0 || standing || answers.iter().any(|(_, o)| *o == Offer::Repeat);
        let mut said: Vec<String> = answers.into_iter().map(|(s, _)| s).collect();
        said.extend(left_out.iter().map(|n| format!("{n}: asked less than a minute ago, not again yet")));
        (!said.is_empty()).then(|| AskedAbout { said: said.join("; "), may_land })
    }

    /// Note what `node` answered when it was asked about `person`. `theirs`:
    /// the node is that person's.
    pub(super) fn note_node_answer(&self, person: &str, node: &str, theirs: bool, got: Result<&PersonFetch, &FetchFailed>) {
        let (answer, offered, already_held) = match got {
            // Edge answered itself: the node was asked within the last minute,
            // and its answer then still stands. "0 offered" is not "no key".
            Ok(PersonFetch::Fetched { pages: 0, .. }) => return,
            // Whether they are kept is read when the answer is read
            // ([`Self::answers_with`]).
            Ok(PersonFetch::Fetched { offered, already_held, .. }) => (Answer::RowsNotKept, *offered, *already_held),
            Ok(PersonFetch::NotReachableWithoutCode) => (Answer::NoKey, 0, 0),
            Ok(PersonFetch::NoSession) => (Answer::NoAnswer, 0, 0),
            Err(FetchFailed::NoRoute(_)) => (Answer::NoRoute, 0, 0),
            Err(FetchFailed::NoAnswer(_)) => (Answer::NoAnswer, 0, 0),
        };
        {
            let mut asks = requests::lock(&self.connect.asks);
            let key = (person.to_owned(), node.to_owned());
            match answer {
                // Nothing reached it, so it was not asked.
                Answer::NoRoute => {
                    asks.remove(&key);
                }
                // The minute runs from the question.
                Answer::NoAnswer => {}
                _ => {
                    asks.insert(key, (Instant::now(), answer == Answer::RowsNotKept));
                }
            }
        }
        self.keep_answer(person, NodeAnswer { node: node.to_owned(), who: self.who_is(node, theirs), answer, reason: None, offered, already_held });
    }

    /// `node` is being asked: no answer until there is one. An answer that
    /// still stands is not replaced by that.
    pub(super) fn note_node_asked(&self, person: &str, node: &str, theirs: bool) {
        let stands = requests::lock(&self.connect.answers)
            .get(&(person.to_owned(), node.to_owned()))
            .is_some_and(|(_, at)| at.elapsed() < ANSWER_STANDS);
        if !stands {
            self.keep_answer(
                person,
                NodeAnswer {
                    node: node.to_owned(),
                    who: self.who_is(node, theirs),
                    answer: Answer::NoAnswer,
                    reason: None,
                    offered: 0,
                    already_held: 0,
                },
            );
        }
    }

    fn keep_answer(&self, person: &str, a: NodeAnswer) {
        let mut all = requests::lock(&self.connect.answers);
        if all.len() >= ANSWERS_KEPT {
            all.retain(|_, (_, at)| at.elapsed() < ANSWER_STANDS);
        }
        let key = (person.to_owned(), a.node.clone());
        if all.len() < ANSWERS_KEPT || all.contains_key(&key) {
            all.insert(key, (a, Instant::now()));
        }
    }

    fn who_is(&self, node: &str, theirs: bool) -> Who {
        if theirs {
            Who::TheirDevice
        } else if self.inbox.is_forwarder(&PeerRef::new(node)) {
            Who::ServeNode
        } else {
            Who::Other
        }
    }

    /// The nodes' answers about `person`, read against what is held: rows that
    /// were offered and do not read carry persist's token where persist refuses
    /// to read what it holds, and [`NOT_LANDED_YET`] where they, or rows they
    /// rest on, are not here; rows that all read and carry no key are `no_key`.
    /// A serve node this one has no link to was not asked.
    fn answers_with(&self, person: &str, held: &PersonRows) -> Vec<NodeAnswer> {
        let mut out = self.connect.answers_about(person);
        for a in &mut out {
            if a.answer != Answer::RowsNotKept {
                continue;
            }
            let all_kinds = held.key_record && held.owner_bindings > 0 && held.devices > 0;
            match &held.why {
                Some((token, _)) => a.reason = Some((*token).to_owned()),
                None if a.offered > 0 && !all_kinds => a.reason = Some(NOT_LANDED_YET.to_owned()),
                None => a.answer = Answer::NoKey,
            }
        }
        let asked: BTreeSet<String> = out.iter().map(|a| a.node.clone()).collect();
        let me = self.mesh().map(|m| m.key_id().to_owned()).unwrap_or_default();
        for node in self.inbox.forwarder_nodes() {
            if !asked.contains(&node) && node != me {
                out.push(NodeAnswer {
                    node,
                    who: Who::ServeNode,
                    answer: Answer::NotAsked,
                    reason: None,
                    offered: 0,
                    already_held: 0,
                });
            }
        }
        out.sort_by(|a, b| (a.who, &a.node).cmp(&(b.who, &b.node)));
        out
    }

    /// What the nodes answered so far, while a search runs (memory only).
    pub(crate) fn answers_so_far(&self, person: &str) -> Vec<NodeAnswer> {
        self.answers_with(person, &PersonRows::default())
    }

    /// Rows admitted from other nodes, as they are (edge `admitted`).
    pub(crate) fn rows_arriving(&self) -> Option<tokio::sync::watch::Receiver<u64>> {
        self.mesh()?.with_handle(|h| h.admitted())
    }

    /// The nodes a link is attributed to now.
    pub(crate) fn linked_nodes(&self) -> BTreeSet<String> {
        self.mesh().map(|m| m.attributed_peers().into_iter().collect()).unwrap_or_default()
    }

    /// **Find a key of `person`'s to seal to**: the one held, or the nodes that
    /// may hold their rows are asked, and the search ends when a key READS here.
    /// At most `INVITE_FETCH_WAIT` in all; rows that land later wake the request
    /// again. `label` names the asker in the log.
    pub(crate) async fn look_for_keys(&self, person: &str, label: &str) -> KeyLook {
        if let Ok((keys, _)) = self.invite_keys(person).await {
            if !keys.is_empty() {
                return KeyLook { keys, answers: Vec::new(), detail: String::new() };
            }
        }
        let mut arriving = self.rows_arriving();
        // In a task of its own: a key that reads before the last node answered
        // ends the search, and the line about the offered rows is still due.
        let mut fetch = {
            let (host, who, label) = (self.clone(), person.to_owned(), label.to_owned());
            crate::workload::spawn_carried(async move { host.fetch_invitee_rows(&who, &label, true).await })
        };
        let mut asked = false;
        let mut until = Instant::now() + INVITE_FETCH_WAIT;
        // A look at the store takes long exactly when the store is busy taking
        // the rows: the next one waits twice as long as the last one took.
        let mut pause = Duration::from_millis(500);
        loop {
            tokio::select! {
                said = &mut fetch, if !asked => {
                    asked = true;
                    // Offered rows come behind whatever the session is
                    // bringing. With none offered nothing will land.
                    let may_land = said.ok().flatten().is_some_and(|a| a.may_land);
                    until = if may_land { until.min(Instant::now() + INVITEE_ROWS_WAIT) } else { Instant::now() };
                }
                () = a_row_or(&mut arriving, pause) => {}
            }
            let look = Instant::now();
            let found = self.has_invite_key(person).await;
            pause = (look.elapsed() * 2).max(Duration::from_millis(500));
            if found || Instant::now() >= until {
                break;
            }
        }
        let held = self.person_rows(person).await;
        let answers = self.answers_with(person, &held);
        let detail = format!(
            "no live device of the invitee held here carries a room_binding_xwing_pubkey ({}; asked {} node(s)); \
             this device goes on trying by itself ({label})",
            held_text(&held),
            answers.iter().filter(|a| a.answer != Answer::NotAsked).count()
        );
        KeyLook { keys: held.keys, answers, detail }
    }

    /// Ask the nodes for `person`'s rows once, for what they hold beside a key
    /// that is here already (who owns the person's node, and the way to it).
    pub(crate) async fn ask_for_rows(&self, person: &str, label: &str) {
        let _ = self.fetch_invitee_rows(person, label, true).await;
    }

    fn say_rows_later(&self, label: &str, person: &str, offered: u32, had: u32, before: usize, counts: BTreeMap<String, u64>) {
        let (host, label, person) = (self.clone(), label.to_owned(), person.to_owned());
        crate::workload::spawn_carried(async move {
            tokio::time::sleep(ROWS_SAID_AFTER).await;
            host.say_rows(&label, &person, offered, had, before, &counts).await;
        });
    }

    /// The lines ten seconds after rows were offered: how many landed, whether a
    /// key reads now, and, where rows are missing, what this node's mesh counted
    /// meanwhile (over every peer), which tells the causes apart. Then a line
    /// for each row that is here and does not count yet, with persist's token.
    ///
    /// A row that never came to the store has no line of its own: edge tells the
    /// host how many ids it handed to the session, never which, and what the
    /// door said to one stays inside edge (`mesh::replicate`, where a
    /// `PutOutcome` is read).
    async fn say_rows(
        &self,
        label: &str,
        person: &str,
        offered: u32,
        had: u32,
        before: usize,
        counts: &BTreeMap<String, u64>,
    ) {
        let here = self.rows_here(person).await;
        let landed = here.rows.values().map(|(_, n)| n).sum::<usize>().saturating_sub(before);
        let key = self.has_invite_key(person).await;
        let now = self.mesh_counts();
        let moved = |token: &str| {
            now.get(token).copied().unwrap_or(0).saturating_sub(counts.get(token).copied().unwrap_or(0))
        };
        tracing::info!(target: requests::LOG_TARGET, "{}", rows_line(label, person, offered, had, landed, key, moved));
        if key {
            return;
        }
        let dir = self.engine.federation_directory();
        let mut waits = Vec::new();
        for (id, (family, _)) in &here.rows {
            let why = match row_state(dir.as_ref(), id).await {
                Ok(RowState::Concluded | RowState::Absent) => continue,
                Ok(RowState::Held(h)) => h.reason,
                // Persist names no reason: one signature of a row that needs
                // two, for example.
                Ok(RowState::KeptUnconcluded) => "kept_unconcluded".to_owned(),
                Err(_) => "store_error".to_owned(),
            };
            let lacks = ciris_persist::ask::admit::lacks(dir.as_ref(), id).await.unwrap_or_default();
            waits.push((ten(id), family.as_str(), why, lacks.first().map(ten)));
        }
        for (row, family, why, lacks) in waits.iter().take(ROWS_SAID) {
            let on = lacks.as_ref().map(|r| format!("; it names row {r}, which is not here")).unwrap_or_default();
            tracing::info!(target: requests::LOG_TARGET, "{label}: row {row} ({family}) is here and does not count yet: {why}{on}");
        }
        if waits.len() > ROWS_SAID {
            tracing::info!(target: requests::LOG_TARGET, "{label}: {} more rows are here and do not count yet", waits.len() - ROWS_SAID);
        }
    }

    /// The mesh's counters now (empty without a mesh).
    pub(super) fn mesh_counts(&self) -> std::collections::BTreeMap<String, u64> {
        self.mesh().map(|m| m.metrics_totals()).unwrap_or_default()
    }

    // ─── The invitation ─────────────────────────────────────────────────────

    /// Invite `other` into the room of two, sealed to each of `keys`, with the
    /// request's id inside.
    ///
    /// # Errors
    /// The room, the store, the seal or the mailbox.
    pub(crate) async fn send_connect(
        &self,
        room: &RoomView,
        person: &Writer,
        other: &str,
        keys: &[Vec<u8>],
        request_id: &str,
    ) -> Result<ConnectSent, Refusal> {
        let (w, voice) = self.writer_in(room, person).await?;
        let rcpt = identity_ref_thumbprint(other).ok_or_else(|| store("the invitee is not an identity reference"))?;
        let (proposal, envelopes) =
            self.send_invitation(room, person, &w, voice.as_ref(), rcpt, other, keys, true, Some(request_id)).await?;
        Ok(ConnectSent { proposal: row_hex(&proposal), envelopes })
    }

    /// Seal the kept invitation of `proposal` again, in fresh envelopes: the
    /// same signed proposal, so at the other side it is the same invitation.
    /// `None`: it is not kept, or its proposal is about to close.
    ///
    /// # Errors
    /// The sealed store, the seal or the mailbox.
    pub(crate) async fn send_connect_again(&self, proposal: &str, keys: &[Vec<u8>]) -> Result<Option<ConnectSent>, Refusal> {
        let voices = self.voices().await?;
        let stands = voices
            .proposal(proposal)
            .await
            .map_err(store)?
            .is_some_and(|p| p.expires_at_ms > now_ms() + u64::from(INVITE_TTL_S) * 1000);
        if !stands {
            return Ok(None);
        }
        let Some((rcpt, pt)) = voices.invitation(proposal).await.map_err(store)? else {
            return Ok(None);
        };
        let mut envelopes = Vec::new();
        for kem in keys {
            envelopes.push(self.send_envelope(rcpt, kem, &pt).await?);
            let _ = voices.set_flag(&format!("inv_sealed/{proposal}/{}", kem_mark(kem))).await;
        }
        Ok(Some(ConnectSent { proposal: proposal.to_owned(), envelopes }))
    }

    /// The best that became of `envelopes` (hex ids), and why one still on its
    /// way waits, when edge said.
    pub(crate) async fn envelope_state(&self, envelopes: &[String]) -> (EnvelopeState, Option<&'static str>) {
        let said: Vec<Option<String>> = envelopes
            .iter()
            .map(|e| {
                let mut id = [0u8; 16];
                hex::decode_to_slice(e, &mut id).ok().and_then(|()| self.inbox.outcome(&id))
            })
            .collect();
        let any = |w: &str| said.iter().any(|s| s.as_deref() == Some(w));
        if any("delivered") {
            return (EnvelopeState::Delivered, None);
        }
        if any("held") {
            return (EnvelopeState::Held, None);
        }
        // The outbox hands these over again by itself until their life ends.
        if any(ENVELOPE_RATE_LIMITED) {
            return (EnvelopeState::UnderWay, Some(reason::BUSY_THERE));
        }
        if any("no_route") || any("expired") {
            return (EnvelopeState::UnderWay, Some(reason::NO_ROUTE_YET));
        }
        if any(ENVELOPE_INVALID) && said.iter().all(|s| s.as_deref() == Some(ENVELOPE_INVALID)) {
            return (EnvelopeState::Gone, None);
        }
        // Nobody answers for them yet, and no mail node is linked. Edge sends it
        // the moment one is.
        let waits = envelopes.iter().any(|e| {
            let mut id = [0u8; 16];
            hex::decode_to_slice(e, &mut id).is_ok() && self.inbox.waits_for_a_link(&id)
        });
        if waits {
            return (EnvelopeState::UnderWay, Some(reason::NO_ROUTE_YET));
        }
        // Nothing said yet: edge has it, or an earlier process sent it and the
        // outbox still holds it.
        let kept = match self.voices().await {
            Ok(v) => v.outbox().await.unwrap_or_default().iter().any(|o| envelopes.contains(&o.id)),
            // Unread is not gone: it would be sent a second time.
            Err(_) => true,
        };
        (if kept { EnvelopeState::UnderWay } else { EnvelopeState::Gone }, None)
    }

    /// Forget envelopes still waiting here: a stopped request's do not go.
    pub(crate) async fn drop_connect_envelopes(&self, envelopes: &[String]) {
        let Ok(voices) = self.voices().await else { return };
        for e in envelopes {
            if let Err(err) = voices.drop_outbox(e).await {
                tracing::warn!(envelope = %e, error = %err, "connect requests: an envelope of a stopped request is not dropped; it may still go");
            }
        }
    }

    /// Whether this person's rows for the contact were addressed to them on this
    /// node (`POST /v1/contacts`) and have not gone yet: an add made before
    /// 0.7.7 gave up on sending them after two minutes.
    pub(crate) async fn contact_rows_owed(&self, person: &str, other: &str) -> bool {
        let Ok(voices) = self.voices().await else { return false };
        voices.addressed_to(person, other).await.unwrap_or(false)
            && !voices.flag(&rows_went(person, other)).await.unwrap_or(true)
    }

    /// The contact was added (again): their rows go once more.
    pub(crate) async fn contact_rows_due(&self, person: &str, other: &str) {
        let Ok(voices) = self.voices().await else { return };
        if let Err(e) = voices.kv.delete(format!("flag/{}", rows_went(person, other)).as_bytes()).await {
            tracing::warn!(error = %e, "contacts: this person's rows may not go to a contact added again");
        }
    }

    /// Seal this person's rows for the contact to the contact's keys held here,
    /// once per add. Answers how many device keys they went to: 0 when they had
    /// gone already, or no key is held.
    ///
    /// # Errors
    /// The store, the seal or the mailbox.
    pub(crate) async fn send_contact_rows_once(&self, person: &Writer, other: &str) -> Result<usize, Refusal> {
        let voices = self.voices().await?;
        let mark = rows_went(person.iss(), other);
        if voices.flag(&mark).await.map_err(store)? {
            return Ok(0);
        }
        let n = self.send_contact_rows_sealed(person, other).await?;
        if n > 0 {
            if let Err(e) = voices.set_flag(&mark).await {
                tracing::info!(error = %e, "contacts: that this person's rows went is not kept; they may go twice");
            }
        }
        Ok(n)
    }

    /// An answer to an invitation of ours was read and acted on: the list of
    /// sent invitations and the request it answers are told. A decline counts
    /// only by its signed row, held here, signed by the person asked, answering
    /// a proposal of ours in that room (the envelope itself is signed by nobody).
    pub(super) async fn connect_answered(&self, v: &Value) {
        let room = text_of(v, "room").unwrap_or_default();
        if matches!(v.get_text("accept"), Some(Value::Bool(true))) {
            requests::answered(self, &room, true).await;
            return;
        }
        let Some(Ok(row)) = bytes_of(v, "decline").map(|d| rows::decode_statement(&d)) else { return };
        let by = row.author.clone().unwrap_or_else(|| row.iss.clone());
        if !matches!(first_statement(&self.engine, &row.row_id).await, Ok(Some(_))) {
            return;
        }
        let (Ok(voices), Some(to)) = (self.voices().await, ref_of(&row.payload, "answers")) else { return };
        if !matches!(voices.proposal(&row_hex(&to)).await, Ok(Some(p)) if p.room == room && p.invitee == by) {
            return;
        }
        self.sent_invitation_declined(&room, &by, &to).await;
        if requests::asked_in(self, &room).as_deref() == Some(by.as_str()) {
            requests::answered(self, &room, false).await;
        }
    }

    // ─── The receiving side ─────────────────────────────────────────────────

    /// Hold an invitation that reached this node (`hold_invitation_checked`),
    /// say in the log that it arrived and what became of it, and keep that for
    /// the owner. Nothing about it is ever sent: to its sender a refusal looks
    /// like a delivery.
    pub(super) async fn hold_invitation(&self, person: &str, v: &Value, pt: &[u8], by: &str) -> Result<bool, Refusal> {
        let from = ["pair_with", "inviter_person"].iter().find_map(|k| text_of(v, k)).filter(|p| person_id_reads(p)).unwrap_or_default();
        let room = text_of(v, "room").unwrap_or_default();
        let proposal = bytes_of(v, "proposal").and_then(|p| RowId::of_statement(&p)).map(|r| row_hex(&r)).unwrap_or_default();
        // The sender's id, if it has the agreed shape; a sender before 0.7.7
        // carries none.
        let carried = text_of(v, "request_id").as_deref().and_then(requests::read_id);
        let id = carried.unwrap_or_else(|| requests::id_from(&format!("{room} {proposal}")));
        // Kept per room, as the invitation itself is. The person and the room
        // are the sender's words: nothing is kept for one that does not read.
        let keeps = !from.is_empty() && v.get_text("pair_with").is_some() && seats::group_id32(&room).is_some();
        let before = match self.voices().await {
            Ok(vs) if keeps => vs.arrival(person, &room).await.ok().flatten().filter(|a| a.proposal == proposal),
            _ => None,
        };
        // The same signed invitation again (a second copy, or the sender's
        // later send): said once.
        if before.is_none() {
            requests::say_in(&id, &from, &format!("an invitation arrived (by {by}), room {}", requests::short(&room)));
        }
        let got = self.hold_invitation_checked(person, v, pt, by).await;
        // A flood leaves no note of each: it would push out those of others.
        if matches!(got, Ok(Shown::No(reason::IN_TOO_MANY))) {
            return Ok(false);
        }
        // The claim is proven first, against the rows here, those it brought
        // included; a line of its own says where it is not.
        let proof = match &got {
            Ok(Shown::Yes | Shown::Waits(_)) if !from.is_empty() => {
                let held = self.invitations().await.unwrap_or_default();
                match held.into_iter().find(|i| i.room == room && i.proposal_row == proposal) {
                    Some(inv) => Some(self.inviter_proven(&inv).await),
                    None => None,
                }
            }
            _ => None,
        };
        let proven = proof.as_ref().and_then(InviterProof::told);
        let (stage, why) = match &got {
            Ok(Shown::Yes) => (Stage::Arrived, None),
            Ok(Shown::Waits(w)) => (Stage::Waiting, Some(*w)),
            // This invitation is on the list, or was answered: the copy changes
            // nothing.
            Ok(Shown::No(w)) if *w == reason::IN_ANSWERED_BEFORE && before.is_some() => return Ok(false),
            Ok(Shown::No(w)) => (Stage::NotShown, Some(*w)),
            Err(_) => (Stage::NotShown, Some(reason::IN_NOT_SAVED)),
        };
        let same = before.as_ref().is_some_and(|a| a.stage == stage && a.reason.as_deref() == why && a.proven == proven);
        if !same {
            if let Some(InviterProof::Unproven(w) | InviterProof::Waiting(w)) = &proof {
                requests::say_in(&id, &from, &format!("that it is from {} is NOT proven: {w}", requests::short(&from)));
            }
            let what = match (stage, why) {
                (Stage::Arrived, _) => "it is shown in the list of invitations".to_owned(),
                (Stage::Waiting, w) => format!("it is held and can't be answered yet: {}", requests::words(w.unwrap_or_default())),
                (_, w) => {
                    let w = w.unwrap_or_default();
                    let cause = got.as_ref().err().map(|r| format!(": {r}")).unwrap_or_default();
                    format!("it is NOT shown: {} ({w}){cause}", requests::words(w))
                }
            };
            requests::say_in(&id, &from, &what);
            if keeps {
                let now = now_ms();
                self.keep_arrival(Arrival {
                    request_id: before.as_ref().map_or(id, |a| a.request_id.clone()),
                    owner: person.to_owned(),
                    key_id: from.clone(),
                    room,
                    proposal,
                    stage,
                    reason: why.map(str::to_owned),
                    since_ms: now,
                    started_at_ms: before.as_ref().map_or(now, |a| a.started_at_ms),
                    proven,
                })
                .await;
            }
        }
        // A chat of two only: an open request to that person accepts it when it
        // is proven, and asks for the rows that prove it while they are not
        // here.
        let concerns_them = matches!(proof, Some(InviterProof::Proven | InviterProof::Waiting(_)));
        if stage == Stage::Arrived && v.get_text("pair_with").is_some() && concerns_them {
            requests::they_asked(self, person, &from);
        }
        got.map(|s| !matches!(s, Shown::No(_)))
    }

    /// Keep what became of an arrival, at most [`ARRIVALS_KEPT`] of them: past
    /// that the oldest ones not shown go first.
    async fn keep_arrival(&self, a: Arrival) {
        let Ok(voices) = self.voices().await else { return };
        if let Ok(mut held) = voices.arrivals(&a.owner).await {
            if held.len() >= ARRIVALS_KEPT {
                held.sort_by_key(|h| (h.stage != Stage::NotShown, h.since_ms));
                for old in held.iter().take(held.len() + 1 - ARRIVALS_KEPT) {
                    let _ = voices.drop_arrival(old).await;
                }
            }
        }
        if let Err(e) = voices.put_arrival(&a).await {
            tracing::warn!(error = %e, "connect requests: what became of an invitation that arrived is not kept");
        }
    }

    /// The `in` entries of `owner`. One whose invitation is no longer held was
    /// answered or ran out, and is over; one that waited is read again. A
    /// contact request the owner ignored on this device is one not shown, too.
    ///
    /// # Errors
    /// The sealed store.
    pub(crate) async fn arrivals_of(&self, owner: &str) -> Result<Vec<Arrival>, Refusal> {
        let voices = self.voices().await?;
        let held = self.invitations().await?;
        let mut out = Vec::new();
        for mut a in voices.arrivals(owner).await.map_err(store)? {
            match a.stage {
                Stage::Arrived | Stage::Waiting => {
                    let Some(inv) = held.iter().find(|i| i.room == a.room && i.proposal_row == a.proposal) else {
                        let _ = voices.drop_arrival(&a).await;
                        continue;
                    };
                    // Read again: the rows that prove it may have come since.
                    a.proven = self.inviter_proven_lately(inv).await.told();
                    if a.stage == Stage::Waiting {
                        let claims = self.invitation_claims(inv).await;
                        if crate::peer_block::gate_claims(&self.engine, &claims).await == crate::peer_block::ClaimGate::Take {
                            (a.stage, a.reason, a.since_ms) = (Stage::Arrived, None, now_ms());
                            let _ = voices.put_arrival(&a).await;
                        }
                    }
                }
                // Kept as long as its proposal can stand.
                _ if now_ms().saturating_sub(a.since_ms) > PROPOSAL_TTL_MS => {
                    let _ = voices.drop_arrival(&a).await;
                    continue;
                }
                _ => {}
            }
            out.push(a);
        }
        let ignored = self.ignored(owner).await?;
        {
            // Those put away one by one. Many at once are a number in the list of
            // requests, not a line each here.
            let away: Vec<_> = self.asked(owner).await.map(|l| l.iter().filter(|a| ignored.by_itself(a)).cloned().collect()).unwrap_or_default();
            for a in away {
                let (who, row, at) = (a.who.to_string(), a.row(), a.at_ms);
                let answered = out.iter().any(|a| a.key_id == who && a.proven == Some(true)) || self.is_contact(owner, &who).await == Some(true);
                if !answered {
                    out.push(Arrival {
                        request_id: requests::id_from(&row),
                        owner: owner.to_owned(),
                        key_id: who,
                        room: String::new(),
                        proposal: String::new(),
                        stage: Stage::NotShown,
                        reason: Some(reason::IN_IGNORED.to_owned()),
                        since_ms: at,
                        started_at_ms: at,
                        // Read from the binding they signed.
                        proven: Some(true),
                    });
                }
            }
        }
        out.sort_by(|a, b| b.started_at_ms.cmp(&a.started_at_ms));
        Ok(out)
    }

    /// Whether the other person of `group` said yes and is not in it yet: only
    /// this person is in the room, and their key has let nobody in. After a
    /// leave it has, and connecting again is a new invitation. Whoever came into the
    /// room by the other's invitation waits for nobody there: they are alone in it
    /// because the other left.
    pub(crate) async fn seat_on_its_way(&self, owner: &str, group: &str) -> bool {
        let Ok(Some(room)) = self.view(group).await else { return false };
        let Ok(Some(me)) = self.speaker(&room, owner).await else { return false };
        if room.roster.len() != 1 || room.roster[0] != me || !room.founders.contains(&me) {
            return false;
        }
        matches!(self.wrote_in(&me, |_, dimension| dimension.starts_with(WIDENING)).await, Some(false))
    }

    /// Whether a row signed by the room key `me` is one `is` says yes to
    /// (family, dimension). `None`: the store did not answer.
    async fn wrote_in(&self, me: &str, is: impl Fn(&str, &str) -> bool) -> Option<bool> {
        let dir = self.engine.federation_directory();
        for id in rows::rows_by_signer(dir.as_ref(), me).await.ok()? {
            let Ok(Some(st)) = first_statement(&self.engine, &id).await else { continue };
            let Ok(row) = rows::decode_statement(&st) else { continue };
            if is(&row.family, &text_of(&row.payload, "dimension").unwrap_or_default()) {
                return Some(true);
            }
        }
        Some(false)
    }

    // ─── The rooms list ─────────────────────────────────────────────────────

    /// Whether `room` is a chat this device began and nobody ever came to: a
    /// private room it founded for a chat, with only this person in it, no
    /// message, and no request working on it. The app offers to go on with it
    /// or to leave it; the node never removes it. (A room of a 0.7.6 or earlier
    /// call that was given up half way is known by its founding name alone.)
    pub async fn unfinished_chat(&self, room: &RoomView, owner: &str) -> bool {
        if !room.private || room.roster.len() != 1 {
            return false;
        }
        let Ok(Some(me)) = self.speaker(room, owner).await else { return false };
        if room.roster[0] != me || !room.founders.contains(&me) {
            return false;
        }
        let other = self.pair_with(&room.group).await;
        if room.name.as_deref() != Some(PAIR_ROOM_NAME) && other.is_none() {
            return false;
        }
        // Also while the request has not come to its room yet: it will use
        // this one.
        !requests::works_on(self, owner, other.as_deref(), &room.group).await && !self.holds_words(&room.group, &me).await
    }

    /// Whether this person's room key `me` ever wrote a message or a file in
    /// its room, or let somebody in (whoever came may have written). Read by
    /// the rows that key signed, never by a walk over every message held; "yes"
    /// stays, "no" is read again after a few seconds.
    async fn holds_words(&self, group: &str, me: &str) -> bool {
        if let Some((at, yes)) = requests::lock(&self.connect.words_in).get(group).copied() {
            if yes || at.elapsed() < WORDS_STAND {
                return yes;
            }
        }
        let families: Vec<String> =
            [CHAT_DIMENSION, FILE_DIMENSION].iter().filter_map(|d| super::family_of_dimension(d)).collect();
        let wrote = self
            .wrote_in(me, |family, dimension| families.iter().any(|f| f == family) || dimension.starts_with(WIDENING))
            .await;
        // Unread is not "no": a chat with words in it must not be called
        // unfinished.
        let Some(yes) = wrote else { return true };
        requests::lock(&self.connect.words_in).insert(group.to_owned(), (Instant::now(), yes));
        yes
    }
}

/// The dimension of the row that lets somebody into a room (persist
/// `ask::produce::counted_widening`), without its version.
const WIDENING: &str = "membership:widening:";

/// The mesh counters that say where offered rows stopped: offers handed to a
/// session, rows then asked for (none: the session never took the offers),
/// frames dropped at a full queue, answers that never came, a store that could
/// not take them, rows the door refused.
const COUNTS: [&str; 6] = [
    ciris_edge::mesh::person_rows::TOKEN_OFFERED,
    ciris_edge::mesh::replicate::TOKEN_WANT_IDS_SENT,
    ciris_edge::mesh::node::TOKEN_REPL_BACKLOG,
    ciris_edge::mesh::replicate::TOKEN_WANT_TIMEOUT_RETRY,
    ciris_edge::mesh::driver::TOKEN_STORE_UNAVAILABLE,
    ciris_edge::mesh::replicate::TOKEN_ROW_REFUSED,
];

/// Whether a node may be asked about a person now, given when it was last asked
/// and whether it then named rows. One that did is left alone for a minute by
/// everybody: edge would answer in its place. `sparing` leaves every node alone
/// for that long; the add by ID is not, because a node that did not know the
/// person may have learned of them seconds later, while somebody waits.
fn may_ask(last: Option<(Instant, bool)>, now: Instant, sparing: bool) -> bool {
    last.is_none_or(|(at, had_rows)| now.duration_since(at) >= ASK_AGAIN_AFTER || !(sparing || had_rows))
}

/// The first ten characters of a row's id.
fn ten(id: &RowId) -> String {
    row_hex(id).chars().take(10).collect()
}

/// The line about offered rows, ten seconds later.
fn rows_line(label: &str, person: &str, offered: u32, had: u32, landed: usize, key: bool, moved: impl Fn(&str) -> u64) -> String {
    let mut s = format!(
        "{label}: rows of {}, {} s after they were offered: offered {offered} ({had} more were here), landed {landed}, an invite key \
         reads: {}",
        requests::short(person),
        ROWS_SAID_AFTER.as_secs(),
        if key { "yes" } else { "NO" },
    );
    if usize::try_from(offered).is_ok_and(|o| landed < o) {
        let counts: Vec<String> = COUNTS.iter().map(|t| format!("{t} +{}", moved(t))).collect();
        s.push_str(&format!("; meanwhile in this node's mesh: {}", counts.join(", ")));
    }
    s
}

/// What is held about a person, in words.
fn held_text(h: &PersonRows) -> String {
    let mut s = format!(
        "key record {}, owner bindings {}, devices {}, invite key {}",
        if h.key_record { "yes" } else { "no" },
        h.owner_bindings,
        h.devices,
        if h.keys.is_empty() { "NO" } else { "yes" }
    );
    if let Some((token, words)) = &h.why {
        s.push_str(&format!(" ({token}: {})", words.chars().take(160).collect::<String>()));
    }
    s
}

/// Resolves when a row was admitted from another node, or after `pause`; never
/// sooner than `pause`'s half, so rows that arrive in a stream are one look.
async fn a_row_or(arriving: &mut Option<tokio::sync::watch::Receiver<u64>>, pause: Duration) {
    tokio::time::sleep(pause / 2).await;
    let gone = match arriving.as_mut() {
        Some(r) => matches!(tokio::time::timeout(pause * 3, r.changed()).await, Ok(Err(_))),
        None => {
            tokio::time::sleep(pause / 2).await;
            false
        }
    };
    if gone {
        *arriving = None;
    }
}

/// The request by which a node tells a contact's node whose it is.
pub(crate) const CONTACT_NODE_KIND: u32 = 0x0000_0A03;
/// How long one waits for its answer.
const CONTACT_NODE_WAIT: Duration = Duration::from_secs(10);

/// An owner binding that is addressed to one contact.
struct AddressedBinding {
    node: String,
    person: String,
    contact: String,
}

/// `st` as such a binding, in the person's voice or the node's.
fn addressed_binding_of(st: &[u8]) -> Option<AddressedBinding> {
    let r = rows::decode_statement(st).ok()?;
    if r.row_type != "delegates_to" || r.family != family_id(crate::auth::ownership::OWNERSHIP_FAMILY) || crate::room_binding::in_room_binding_of(st).is_some() {
        return None;
    }
    let contact = super::text_of(&r.payload, "for_key_id")?;
    let person = r.author.clone().unwrap_or_else(|| r.iss.clone());
    (r.iss == person || r.iss == r.sub).then_some(AddressedBinding { node: r.sub, person, contact })
}

fn ten_of(node: &str) -> &str {
    node.rsplit(':').next().and_then(|k| k.get(..6)).unwrap_or(node)
}

/// Edge's handler of [`CONTACT_NODE_KIND`].
pub(crate) struct ContactNodeHandler {
    pub(crate) rooms: RoomsHost,
    pub(crate) me: String,
}

#[async_trait::async_trait]
impl ciris_edge::mesh::node::RequestHandler for ContactNodeHandler {
    async fn handle(&self, req: ciris_edge::mesh::node::IncomingRequest) -> (Status, Vec<u8>) {
        self.rooms.on_contact_node(&self.me, &req.sender_key_id, &req.payload).await;
        (Status::Ok, Vec::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A node that named rows is not asked again within the minute by anybody;
    /// one that knew nothing only by whoever has time.
    #[test]
    fn a_node_is_not_asked_twice_in_a_minute() {
        let now = Instant::now();
        let ago = |s: u64| now.checked_sub(Duration::from_secs(s)).expect("the clock is older than two minutes");
        for sparing in [true, false] {
            assert!(may_ask(None, now, sparing));
            assert!(!may_ask(Some((ago(30), true)), now, sparing), "edge answers in its place");
            assert!(may_ask(Some((ago(60), true)), now, sparing));
        }
        assert!(!may_ask(Some((ago(30), false)), now, true));
        assert!(may_ask(Some((ago(3), false)), now, false), "somebody waits, and it may know them by now");
    }

    /// Edge keeps an envelope until somebody answers for its recipient: that is
    /// no outcome, and it is over with the first one.
    #[test]
    fn a_waiting_envelope_is_known_as_one() {
        use ciris_edge::mesh::mailbox::SendOutcome;
        use ciris_edge::mesh::wire::mailbox::MailHost;
        let inbox = super::super::Inbox::new();
        let id = [7u8; 16];
        assert!(!inbox.waits_for_a_link(&id));
        MailHost::outcome(&*inbox, id, SendOutcome::Waiting);
        assert!(inbox.waits_for_a_link(&id) && inbox.outcome(&id).is_none());
        MailHost::outcome(&*inbox, id, SendOutcome::Delivered);
        assert!(!inbox.waits_for_a_link(&id));
        assert_eq!(inbox.outcome(&id).as_deref(), Some("delivered"));
    }

    /// Edge's answer in a node's place is no answer of that node.
    #[test]
    fn a_repeat_is_not_nothing_offered() {
        let said = |pages, offered, already_held| PersonFetch::Fetched { pages, offered, already_held, complete: true, resume: None };
        assert_eq!(Offer::of(&said(0, 0, 0)), Offer::Repeat);
        assert_eq!(Offer::of(&said(1, 7, 1)), Offer::Rows(7, 1));
        assert_eq!(Offer::of(&said(1, 0, 8)), Offer::Rows(0, 8));
        assert_eq!(Offer::of(&PersonFetch::NotReachableWithoutCode), Offer::Nothing);
    }

    /// The line says how many were offered and landed and whether a key reads,
    /// and what the mesh counted where rows are missing.
    #[test]
    fn the_line_about_offered_rows() {
        let person = "urn:ietf:params:oauth:ckt:sha-256:BobKeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let offers = |t: &str| if t == "mesh_person_rows_offered" { 7 } else { 0 };
        let missing = rows_line("connect request ab12cd34", person, 7, 1, 0, false, offers);
        assert_eq!(
            missing,
            "connect request ab12cd34: rows of BobKey, 10 s after they were offered: offered 7 (1 more were here), landed 0, an \
             invite key reads: NO; meanwhile in this node's mesh: mesh_person_rows_offered +7, mesh_want_ids_sent +0, \
             mesh_node_repl_backlog +0, mesh_want_timeout_retry +0, mesh_driver_store_unavailable +0, mesh_row_refused +0"
        );
        let all = rows_line("connect request ab12cd34", person, 7, 1, 7, true, offers);
        assert!(all.ends_with("landed 7, an invite key reads: yes"), "{all}");
    }
}
