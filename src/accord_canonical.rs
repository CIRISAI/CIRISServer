//! **Adding a canonical: a later trust root through the node** (0.7.7,
//! CIRISServer#1052; CC 2.6.1.11, CC 4.2.1).
//!
//! A serve node (a canonical) is added, withdrawn or replaced only by a later
//! version of the trust root, counted by a strict majority of the holders of
//! the version in force. On 2026-12-20 that ran as `genesis-ceremony amend`,
//! files and a hand import. Here the node does it:
//!
//! 1. Each new serve node's two rows are signed on that node
//!    (`POST /v1/ceremony/pipeline/seat-drafts`, served to its owner).
//! 2. **`POST propose`** (this node's owner, or its own machine): the rows are
//!    checked as the import will read them, the successor is built over the
//!    head in force ([`crate::ceremony_seat::successor_terms`]) and kept
//!    as a proposal (its unsigned payload and the seat rows it names).
//!    `withdraw` and `supersede` are the same proposal with a seat left out,
//!    or left out and another added.
//! 3. **`GET pending`** (anyone: accord traffic is clear, CC 3.3.4 "Reach"):
//!    every proposal, with its payload, the voices held and the count. A
//!    proposal this node made and nobody has voiced yet is listed from its
//!    own store; once one holder's voice is held, persist holds it short of
//!    its count (`Engine::held_successors`) and it is listed from there.
//! 4. **`POST voice-draft`** (anyone): the voice a named holder signs over
//!    the payload, the bytes their token signs. The holder signs on their own
//!    device (the accord's device-signing pair, or `genesis-ceremony`).
//! 5. **`POST cosign`** (anyone: the holder's signature is the authority, as
//!    at `POST /v1/accord/rows`): the voice and the proposal's seat rows go
//!    through persist's genesis door (`Engine::put_genesis_bundle`), which
//!    keeps a valid voice short of its count and places the bundle when the
//!    count is met. The answer says which: `held_short` with the count, or
//!    `imported`.
//! 6. **`POST add`** (owner or own machine): a whole signed successor (every
//!    voice and every row, e.g. `check-amend`'s import file) imported at once.
//!
//! **What this never does: send a successor to a peer.** A release that
//! cannot read two versions of the trust root reads its root as undecided when
//! it is handed a later one (2026-12-20: every node on 0.7.1 or earlier). A
//! successor reaches other nodes by the release that ships it
//! (`crate::trust_root_shipped`) and, once edge carries successors only to
//! peers that can read them, over the mesh (CIRISEdge#1188). Nothing here
//! wakes the store's carriage or posts to a peer.
//!
//! The kept proposals are ceremony metadata, not rows: public data (the
//! unsigned payload and the seat rows, each signed by its seat), kept as one
//! JSON file per proposal under `<home>/ceremony/proposals/` (in memory on a
//! node with no home) so a restart between the proposal and its first voice
//! loses nothing.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use ciris_persist::ceremony::{check_key_record, check_seat_binding};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::genesis;
use ciris_persist::Engine;
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::genesis::GenesisPlacement;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::ceremony_seat::{successor_terms, NewSeat};

/// The conformance feature word: `/v1/accord/canonical/{propose, pending,
/// voice-draft, cosign, add, withdraw, supersede}` serve a later trust root
/// (0.7.7). A client gates the trust root card's proposal on it.
pub const FEATURE: &str = "accord:canonical:later-root";

fn refuse(code: StatusCode, reason_id: &'static str, detail: impl std::fmt::Display) -> Response {
    crate::auth::refusal::refuse_detail(code, reason_id, "The trust root change couldn't be done.", detail)
}

fn bad(detail: impl std::fmt::Display) -> Response {
    refuse(StatusCode::BAD_REQUEST, "accord.canonical_bad_request", detail)
}

fn unavailable(detail: impl std::fmt::Display) -> Response {
    refuse(StatusCode::SERVICE_UNAVAILABLE, "accord.canonical_unavailable", detail)
}

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0)
}

fn unhex(field: &str, s: &str) -> Result<Vec<u8>, Response> {
    hex::decode(s.trim()).map_err(|e| bad(format!("{field}: {e}")))
}

/// One proposal this node keeps until it is imported.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Proposal {
    /// The successor's object id, hex.
    pub object_id: String,
    /// Its version.
    pub version: u64,
    /// The bundle it extends, hex.
    pub prev: String,
    /// Its `asserted_at`, POSIX ms (every voice's `iat`).
    pub asserted_at_ms: u64,
    /// The unsigned payload every voice signs, hex.
    pub payload: String,
    /// The seat rows it names that a node may not hold yet (each new seat's
    /// `key:record` and binding), hex. The genesis door does not store the
    /// rows of a bundle held short, so they are offered with every voice.
    pub rows: Vec<String>,
    /// The seats it adds.
    pub seats_added: Vec<String>,
    /// The seats it leaves out.
    pub seats_withdrawn: Vec<String>,
}

/// Where proposals are kept.
#[derive(Default)]
pub struct Proposals {
    dir: Option<PathBuf>,
    mem: Mutex<BTreeMap<String, Proposal>>,
}

impl Proposals {
    /// Kept under `home/ceremony/proposals`, or in memory with no home.
    #[must_use]
    pub fn new(home: Option<PathBuf>) -> Self {
        let dir = home.map(|h| h.join("ceremony").join("proposals"));
        let mut mem = BTreeMap::new();
        if let Some(d) = &dir {
            if let Ok(rd) = std::fs::read_dir(d) {
                for e in rd.flatten() {
                    let read = std::fs::read(e.path()).ok().and_then(|b| serde_json::from_slice::<Proposal>(&b).ok());
                    match read {
                        Some(p) => {
                            mem.insert(p.object_id.clone(), p);
                        },
                        None => tracing::warn!(path = %e.path().display(), "accord: a kept trust root proposal does not read; left as it is"),
                    }
                }
            }
        }
        Self { dir, mem: Mutex::new(mem) }
    }

    fn put(&self, p: &Proposal) -> Result<(), String> {
        if let Some(d) = &self.dir {
            std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
            let path = d.join(format!("{}.json", p.object_id));
            let tmp = d.join(format!("{}.json.tmp", p.object_id));
            let body = serde_json::to_vec_pretty(p).map_err(|e| e.to_string())?;
            std::fs::write(&tmp, body).map_err(|e| format!("{}: {e}", tmp.display()))?;
            std::fs::rename(&tmp, &path).map_err(|e| format!("{}: {e}", path.display()))?;
        }
        self.mem.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(p.object_id.clone(), p.clone());
        Ok(())
    }

    fn get(&self, object_id: &str) -> Option<Proposal> {
        self.mem.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(object_id).cloned()
    }

    fn all(&self) -> Vec<Proposal> {
        self.mem.lock().unwrap_or_else(std::sync::PoisonError::into_inner).values().cloned().collect()
    }

    /// Forget a proposal once it is in force (its rows are then held).
    fn done(&self, object_id: &str) {
        if let Some(d) = &self.dir {
            let _ = std::fs::remove_file(d.join(format!("{object_id}.json")));
        }
        self.mem.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(object_id);
    }
}

#[derive(Clone)]
struct St {
    engine: Arc<Engine>,
    proposals: Arc<Proposals>,
}

#[derive(Deserialize)]
struct SeatRows {
    /// The seat's `key:record` statement, hex (`seat-drafts`' `record.statement`).
    record: String,
    /// Its seat binding, hex (`seat-drafts`' `binding.statement`).
    binding: String,
}

#[derive(Deserialize)]
struct ProposeBody {
    /// The seats to add, each with the two rows it signed.
    #[serde(default)]
    seats: Vec<SeatRows>,
    /// The seats to leave out (identity references).
    #[serde(default)]
    withdraw: Vec<String>,
    /// The successor's instant; default now.
    #[serde(default)]
    asserted_at_ms: Option<u64>,
}

/// The head in force, or the refusal.
async fn head_in_force(e: &Engine) -> Result<GenesisPlacement, Response> {
    match e.genesis_in_force().await {
        Ok(g) => g.head.ok_or_else(|| {
            refuse(StatusCode::CONFLICT, "accord.canonical_no_head", "This device has no single trust root in force, so there's nothing to add to.")
        }),
        Err(err) => Err(unavailable(format!("read the trust root in force: {err}"))),
    }
}

/// Check one new seat's rows as the import will read them and name it.
fn read_seat(i: usize, s: &SeatRows) -> Result<(NewSeat, Vec<u8>, Vec<u8>), Response> {
    let record = unhex(&format!("seats[{i}].record"), &s.record)?;
    let binding = unhex(&format!("seats[{i}].binding"), &s.binding)?;
    let rec = check_key_record(&record)
        .map_err(|err| refuse(StatusCode::UNPROCESSABLE_ENTITY, "accord.canonical_seat_refused", format!("seats[{i}].record: {err}")))?;
    let rec_id = RowId::of_statement(&record)
        .map(|r| r.0)
        .ok_or_else(|| refuse(StatusCode::UNPROCESSABLE_ENTITY, "accord.canonical_seat_refused", format!("seats[{i}].record: no row id")))?;
    let bind_id = RowId::of_statement(&binding)
        .map(|r| r.0)
        .ok_or_else(|| refuse(StatusCode::UNPROCESSABLE_ENTITY, "accord.canonical_seat_refused", format!("seats[{i}].binding: no row id")))?;
    check_seat_binding(&binding, &rec.key, &rec_id)
        .map_err(|err| refuse(StatusCode::UNPROCESSABLE_ENTITY, "accord.canonical_seat_refused", format!("seats[{i}].binding: {err}")))?;
    let iref = ciris_persist::ceremony::identity_ref_of(&rec.key);
    Ok((NewSeat { identity_ref: iref, record: rec_id, binding: bind_id }, record, binding))
}

/// Build, check and keep a proposal: the heart of `propose`, `withdraw` and
/// `supersede`.
async fn make_proposal(st: &St, req: ProposeBody) -> Response {
    if req.seats.len() > 8 || req.withdraw.len() > 8 {
        return bad("at most eight seats added and eight withdrawn in one change");
    }
    let head = match head_in_force(&st.engine).await {
        Ok(h) => h,
        Err(r) => return r,
    };
    let mut seats = Vec::new();
    let mut rows = Vec::new();
    for (i, s) in req.seats.iter().enumerate() {
        match read_seat(i, s) {
            Ok((seat, record, binding)) => {
                seats.push(seat);
                rows.push(hex::encode(record));
                rows.push(hex::encode(binding));
            },
            Err(r) => return r,
        }
    }
    let withdraw: Vec<String> = req.withdraw.iter().map(|w| w.trim().to_owned()).collect();
    let t = req.asserted_at_ms.unwrap_or_else(now_ms).max(head.asserted_at + 1);
    let terms = match successor_terms(&head, &seats, &withdraw, t) {
        Ok(t) => t,
        Err(m) => return refuse(StatusCode::CONFLICT, "accord.canonical_refused", m),
    };
    let payload = cde::encode(&ciris_persist::ceremony::bundle_payload(&terms));
    let object_id = hex::encode(ciris_persist::ceremony::bundle_object_id(&terms));
    let p = Proposal {
        object_id: object_id.clone(),
        version: terms.version,
        prev: hex::encode(head.object_id),
        asserted_at_ms: terms.asserted_at_ms,
        payload: hex::encode(&payload),
        rows,
        seats_added: seats.iter().map(|s| s.identity_ref.clone()).collect(),
        seats_withdrawn: withdraw,
    };
    if let Err(m) = st.proposals.put(&p) {
        return unavailable(format!("keep the proposal: {m}"));
    }
    tracing::info!(object_id = %object_id, version = p.version, added = p.seats_added.len(), withdrawn = p.seats_withdrawn.len(), "accord: a later trust root is proposed here; it waits for the holders' voices");
    let holders: Vec<&str> = head.holders.iter().map(|h| h.identity_ref.as_str()).collect();
    let needed = genesis::root_count_needed(holders.iter().copied(), holders.len());
    Json(json!({
        "proposal": p,
        "state": "proposed",
        "head": { "object_id": hex::encode(head.object_id), "version": head.version, "serve_nodes": head.seats.iter().map(|s| s.identity_ref.clone()).collect::<Vec<_>>() },
        "serve_nodes": terms.serve_nodes,
        "holders": holders,
        "voices_held": Vec::<String>::new(),
        "voices_needed": needed,
    }))
    .into_response()
}

async fn propose(State(st): State<St>, b: axum::body::Bytes) -> Response {
    let req: ProposeBody = match serde_json::from_slice(&b) {
        Ok(r) => r,
        Err(e) => return bad(e),
    };
    if req.seats.is_empty() && req.withdraw.is_empty() {
        return bad("seats: at least one seat to add (or withdraw one)");
    }
    make_proposal(&st, req).await
}

#[derive(Deserialize)]
struct WithdrawBody {
    /// The seat to leave out (identity reference).
    seat: String,
    #[serde(default)]
    asserted_at_ms: Option<u64>,
}

/// `POST withdraw {seat}`: a proposal that leaves one seat out.
async fn withdraw(State(st): State<St>, b: axum::body::Bytes) -> Response {
    let req: WithdrawBody = match serde_json::from_slice(&b) {
        Ok(r) => r,
        Err(e) => return bad(e),
    };
    make_proposal(&st, ProposeBody { seats: Vec::new(), withdraw: vec![req.seat], asserted_at_ms: req.asserted_at_ms }).await
}

#[derive(Deserialize)]
struct SupersedeBody {
    /// The seat that leaves.
    old: String,
    /// The seat that takes its place: its two rows.
    record: String,
    binding: String,
    #[serde(default)]
    asserted_at_ms: Option<u64>,
}

/// `POST supersede {old, record, binding}`: a proposal that replaces one seat
/// with another.
async fn supersede(State(st): State<St>, b: axum::body::Bytes) -> Response {
    let req: SupersedeBody = match serde_json::from_slice(&b) {
        Ok(r) => r,
        Err(e) => return bad(e),
    };
    make_proposal(
        &st,
        ProposeBody {
            seats: vec![SeatRows { record: req.record, binding: req.binding }],
            withdraw: vec![req.old],
            asserted_at_ms: req.asserted_at_ms,
        },
    )
    .await
}

/// The texts of a payload member (a CBOR set: a tagged array).
fn texts(v: Option<&Value>) -> Vec<String> {
    let mut v = v;
    while let Some(Value::Tag(_, inner)) = v {
        v = Some(inner.as_ref());
    }
    v.and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_text).map(str::to_owned).collect()).unwrap_or_default()
}

/// `GET pending`: every later trust root this node knows of that is not in
/// force: its own proposals nobody has voiced, and the successors persist
/// holds short of their count. Public (CC 3.3.4 "Reach": a successor short
/// of its count may be served to anyone, as pending; it places nothing).
async fn pending(State(st): State<St>) -> Response {
    let head = st.engine.genesis_in_force().await.ok().and_then(|g| g.head);
    let holders: Vec<String> = head.as_ref().map(|h| h.holders.iter().map(|x| x.identity_ref.clone()).collect()).unwrap_or_default();
    let held = match st.engine.held_successors().await {
        Ok(h) => h,
        Err(err) => return unavailable(format!("read the successors held: {err}")),
    };
    let mut out = Vec::new();
    let mut listed = std::collections::BTreeSet::new();
    for h in &held {
        let oid = h.object.hex();
        listed.insert(oid.clone());
        let p = st.proposals.get(&oid);
        let payload = cde::decode(&h.payload).ok();
        out.push(json!({
            "object_id": oid,
            "version": h.version,
            "prev": h.prev.hex(),
            "payload": hex::encode(&h.payload),
            "state": "held_short",
            "voices_held": h.voices_held,
            "voices_needed": h.voices_needed,
            "who_may_voice": holders.iter().filter(|k| !h.voices_held.contains(k)).collect::<Vec<_>>(),
            "serve_nodes": texts(payload.as_ref().and_then(|p| p.get_text("serve_nodes"))),
            "seats_added": p.as_ref().map(|p| p.seats_added.clone()),
            "seats_withdrawn": p.as_ref().map(|p| p.seats_withdrawn.clone()),
            "rows_held_here": p.is_some(),
        }));
    }
    let needed = genesis::root_count_needed(holders.iter().map(String::as_str), holders.len());
    let head_id = head.as_ref().map(|h| hex::encode(h.object_id));
    for p in st.proposals.all() {
        if listed.contains(&p.object_id) {
            continue;
        }
        // A proposal over another head than the one in force can no longer be
        // counted (its predecessor moved); it is listed as stale.
        let state = if head_id.as_deref() == Some(p.prev.as_str()) { "proposed" } else { "stale" };
        let payload = hex::decode(&p.payload).ok().and_then(|b| cde::decode(&b).ok());
        out.push(json!({
            "object_id": p.object_id,
            "version": p.version,
            "prev": p.prev,
            "payload": p.payload,
            "state": state,
            "voices_held": Vec::<String>::new(),
            "voices_needed": needed,
            "who_may_voice": holders,
            "serve_nodes": texts(payload.as_ref().and_then(|x| x.get_text("serve_nodes"))),
            "seats_added": p.seats_added,
            "seats_withdrawn": p.seats_withdrawn,
            "rows_held_here": true,
        }));
    }
    Json(json!({ "pending": out })).into_response()
}

/// The payload (bytes) and instant of a pending successor, from this node's
/// proposals or from what persist holds short.
async fn payload_of(st: &St, object_id: &str) -> Result<(Vec<u8>, u64), Response> {
    if let Some(p) = st.proposals.get(object_id) {
        let bytes = unhex("payload", &p.payload)?;
        return Ok((bytes, p.asserted_at_ms));
    }
    let held = st.engine.held_successors().await.map_err(|err| unavailable(format!("read the successors held: {err}")))?;
    let h = held
        .into_iter()
        .find(|h| h.object.hex() == object_id)
        .ok_or_else(|| refuse(StatusCode::NOT_FOUND, "accord.canonical_unknown", format!("no pending trust root {object_id} on this node")))?;
    let at = cde::decode(&h.payload)
        .ok()
        .and_then(|p| p.get_text("asserted_at").and_then(Value::as_u64))
        .ok_or_else(|| unavailable("the held successor's payload names no asserted_at"))?;
    Ok((h.payload, at))
}

#[derive(Deserialize)]
struct VoiceDraftBody {
    object_id: String,
    /// The holder's identity reference.
    holder: String,
}

/// `POST voice-draft {object_id, holder}`: the voice a holder of the trust
/// root in force signs over a pending successor (persist's
/// `genesis::bundle_voice_draft` over the kept payload). Its
/// `sig_structure` is what the holder's token signs.
async fn voice_draft(State(st): State<St>, b: axum::body::Bytes) -> Response {
    let req: VoiceDraftBody = match serde_json::from_slice(&b) {
        Ok(r) => r,
        Err(e) => return bad(e),
    };
    let head = match head_in_force(&st.engine).await {
        Ok(h) => h,
        Err(r) => return r,
    };
    let Some(h) = head.holders.iter().find(|h| h.identity_ref == req.holder.trim()) else {
        return refuse(StatusCode::CONFLICT, "accord.canonical_not_a_holder", format!("{} is no holder of the trust root in force", req.holder.trim()));
    };
    let (payload, at) = match payload_of(&st, req.object_id.trim()).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let Ok(value) = cde::decode(&payload) else {
        return unavailable("the kept payload does not decode");
    };
    let d = genesis::bundle_voice_draft(&h.kid, &h.identity_ref, &value, at);
    // The draft must carry the very bytes every other voice signs.
    if d.payload != payload {
        return unavailable("the kept payload does not encode back to itself; nothing drafted");
    }
    // The bundle it extends, as this node holds it, so the holder's tool can
    // show the seats added and dropped (it checks the object id against the
    // payload's own `refs.prev`).
    Json(json!({
        "draft": d.to_json(),
        "object_id": req.object_id.trim(),
        "holder": h.identity_ref,
        "predecessor": {
            "object_id": hex::encode(head.object_id),
            "version": head.version,
            "serve_nodes": head.seats.iter().map(|s| s.identity_ref.clone()).collect::<Vec<_>>(),
        },
    }))
    .into_response()
}

#[derive(Deserialize)]
struct CosignBody {
    /// The pending successor the voice is for.
    object_id: String,
    /// The holder's signed voice, hex.
    statement: String,
    /// The seat rows it names, hex, where this node did not make the
    /// proposal (taken from the proposing node's `pending`).
    #[serde(default)]
    rows: Vec<String>,
}

/// A COSE_Sign1 statement's payload bytes; `None` when it does not read.
fn statement_payload(statement: &[u8]) -> Option<Vec<u8>> {
    let v = match cde::decode(statement).ok()? {
        Value::Tag(_, inner) => *inner,
        other => other,
    };
    v.as_array()?.get(2)?.as_bytes().map(<[u8]>::to_vec)
}

/// Offer `statements` to the genesis door and say what became of `object_id`.
async fn offer(st: &St, object_id: &str, statements: &[Vec<u8>]) -> Response {
    let before = st.engine.genesis_in_force().await.ok().and_then(|g| g.head).map(|h| hex::encode(h.object_id));
    let res = st.engine.put_genesis_bundle(statements, None).await;
    let after = match st.engine.genesis_in_force().await {
        Ok(g) => g.head,
        Err(err) => return unavailable(format!("read the trust root in force: {err}")),
    };
    if after.as_ref().is_some_and(|h| hex::encode(h.object_id) == object_id) {
        st.proposals.done(object_id);
        let h = after.as_ref().map(|h| (h.version, h.seats.iter().map(|s| s.identity_ref.clone()).collect::<Vec<_>>(), h.counted.clone()));
        tracing::info!(object_id, previous = ?before, "accord: the later trust root met its count and is in force on this node");
        return Json(json!({
            "state": "imported",
            "object_id": object_id,
            "version": h.as_ref().map(|x| x.0),
            "serve_nodes": h.as_ref().map(|x| x.1.clone()),
            "counted": h.map(|x| x.2),
        }))
        .into_response();
    }
    match st.engine.held_successors().await {
        Ok(held) => {
            if let Some(h) = held.iter().find(|h| h.object.hex() == object_id) {
                return Json(json!({
                    "state": "held_short",
                    "object_id": object_id,
                    "voices_held": h.voices_held,
                    "voices_needed": h.voices_needed,
                }))
                .into_response();
            }
        },
        Err(err) => return unavailable(format!("read the successors held: {err}")),
    }
    match res {
        Ok(a) => refuse(
            StatusCode::UNPROCESSABLE_ENTITY,
            "accord.canonical_refused",
            format!("the door placed {} bundle(s), not {object_id}, and holds none short", a.placed.len()),
        ),
        Err(err) => refuse(StatusCode::UNPROCESSABLE_ENTITY, "accord.canonical_refused", err),
    }
}

/// `POST cosign {object_id, statement, rows?}`: one holder's voice over a
/// pending successor, with the seat rows it names, through the genesis door.
/// Open, like the accord row door: the authority is the holder's signature,
/// which the door verifies under the key the trust root in force seats.
async fn cosign(State(st): State<St>, b: axum::body::Bytes) -> Response {
    let req: CosignBody = match serde_json::from_slice(&b) {
        Ok(r) => r,
        Err(e) => return bad(e),
    };
    let object_id = req.object_id.trim().to_ascii_lowercase();
    let statement = match unhex("statement", &req.statement) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let (payload, _) = match payload_of(&st, &object_id).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    if statement_payload(&statement).is_some_and(|p| p != payload) {
        return refuse(StatusCode::CONFLICT, "accord.canonical_not_this_proposal", format!("the voice is over another payload than {object_id}'s"));
    }
    let mut statements = Vec::new();
    let mut kept_rows = st.proposals.get(&object_id).map(|p| p.rows).unwrap_or_default();
    kept_rows.extend(req.rows);
    for (i, r) in kept_rows.iter().enumerate() {
        match unhex(&format!("rows[{i}]"), r) {
            Ok(s) => statements.push(s),
            Err(r) => return r,
        }
    }
    statements.push(statement);
    offer(&st, &object_id, &statements).await
}

#[derive(Deserialize)]
struct AddBody {
    /// Every statement of the signed successor (rows and voices), hex.
    statements: Vec<String>,
}

/// `POST add {statements}`: a whole signed successor imported at once (the
/// import file of `genesis-ceremony check-amend`). The door counts it.
async fn add(State(st): State<St>, b: axum::body::Bytes) -> Response {
    let req: AddBody = match serde_json::from_slice(&b) {
        Ok(r) => r,
        Err(e) => return bad(e),
    };
    let mut statements = Vec::with_capacity(req.statements.len());
    for (i, s) in req.statements.iter().enumerate() {
        match unhex(&format!("statements[{i}]"), s) {
            Ok(x) => statements.push(x),
            Err(r) => return r,
        }
    }
    let before = st.engine.genesis_in_force().await.ok().and_then(|g| g.head).map(|h| hex::encode(h.object_id));
    let res = st.engine.put_genesis_bundle(&statements, None).await;
    let after = st.engine.genesis_in_force().await.ok().and_then(|g| g.head);
    match (res, after) {
        (Ok(_), Some(h)) if Some(hex::encode(h.object_id)) != before => {
            let oid = hex::encode(h.object_id);
            st.proposals.done(&oid);
            Json(json!({ "state": "imported", "object_id": oid, "version": h.version, "serve_nodes": h.seats.iter().map(|s| s.identity_ref.clone()).collect::<Vec<_>>(), "counted": h.counted })).into_response()
        },
        (Ok(_), _) => Json(json!({ "state": "unchanged", "object_id": before })).into_response(),
        (Err(err), _) => refuse(StatusCode::UNPROCESSABLE_ENTITY, "accord.canonical_refused", err),
    }
}

/// The later-trust-root routes. `home`: where proposals are kept.
pub fn router(engine: Arc<Engine>, home: Option<PathBuf>) -> Router {
    use axum::routing::{get, post};
    let st = St { engine: Arc::clone(&engine), proposals: Arc::new(Proposals::new(home)) };
    let gated = Router::new()
        .route("/v1/accord/canonical/propose", post(propose))
        .route("/v1/accord/canonical/withdraw", post(withdraw))
        .route("/v1/accord/canonical/supersede", post(supersede))
        .route("/v1/accord/canonical/add", post(add))
        .layer(axum::middleware::from_fn_with_state(engine, crate::ceremony_pipeline::owner_or_loopback))
        .with_state(st.clone());
    Router::new()
        .route("/v1/accord/canonical/pending", get(pending))
        .route("/v1/accord/canonical/voice-draft", post(voice_draft))
        .route("/v1/accord/canonical/cosign", post(cosign))
        .with_state(st)
        .merge(gated)
}
