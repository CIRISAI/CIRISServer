//! **What waits on someone, and what the accord has done** (0.7.7;
//! CIRISServer#1050, part of #1045: "each step should automatically flow to
//! the responsible party").
//!
//! * `GET /v1/accord/waiting?keys=<ref>,<ref>` over the owner's session: every
//!   held row that waits on a person this read is asked for, naming the row
//!   and who must act. The node's owner is always asked for; `keys` adds the
//!   other keys the person holds (an accord holder's key, a pipeline key),
//!   because a node cannot tell which accord key is on the person's token. A
//!   holder who signed a drill or an answer here is known from then on
//!   ([`holder_keys_of`]), and hears of a halt by themselves.
//!   Accord rows are public (CC 3.3.4), so naming a key here reveals nothing;
//!   the session is asked because the list is drawn as the person's own
//!   ("Waiting for you", CSD-149 §2.5).
//! * `GET /v1/accord/events?since_ms=` and `GET /v1/accord/invocations`: the
//!   accord's history (halts, drills, notices and lifecycle rows), open as
//!   `halt-status` is. Both answered 404 before 0.7.7, which the app drew as
//!   an empty history.
//!
//! Every reading is persist's (63.3.0; built on 63.3.1): `Engine::pending_for` (a root grant,
//! a lifecycle row, an owner binding or a later trust root short of its
//! count), `Engine::accord_history` (with `in_force_here`), and the grant
//! reading `ask::accord_root::grant_confers_accepted` for a counted pipeline
//! grant whose owner has not accepted it. This module decides nothing; it
//! asks those reads and names the party each answer names.
//!
//! **A halt's standing is this node's own reading** (CC 3.3.4, rc24: "A past
//! halt shown as lapsed is this node's own reading (the fuse runs on its own
//! elapsed time); the history must label it so, never as a federation
//! fact"). Every halt in these answers carries `in_force_here` with
//! `standing_reading: "this_node"`, never a plain "lapsed".

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use ciris_persist::ask::accord::{AccordEvent, AccordEventKind};
use ciris_persist::ask::pending::{PendingKind, PendingVoice};
use ciris_persist::prelude::Engine;
use serde::Deserialize;
use serde_json::{json, Value};

/// `features` word: `GET /v1/accord/waiting` is served.
pub const FEATURE_WAITING: &str = "accord:waiting";
/// `features` word: `GET /v1/accord/events` and `/invocations` are served.
pub const FEATURE_HISTORY: &str = "accord:history";

/// At most this many keys may be asked about in one read.
const MAX_KEYS: usize = 16;

/// The label every halt's standing carries (CC 3.3.4).
const STANDING_READING: &str = "this_node";
const STANDING_NOTE: &str = "Whether a halt is in force is this node's own reading: its fuse runs on this node's \
     own elapsed time, so another node may read the same halt differently (CC 3.3.4).";

fn refused(code: StatusCode, id: &'static str, detail: impl std::fmt::Display) -> Response {
    let detail = detail.to_string();
    tracing::warn!(reason = id, detail = %detail, "accord: a waiting or history read was not answered");
    (code, Json(json!({ "error": id, "reason_id": id, "detail": detail }))).into_response()
}

/// Why a read was not answered: it waits on a row this node does not hold or
/// cannot read yet (retry; persist 63.3.1 names the row:
/// `AskError::UndecidedAt`, `RootError::waited_row`), or it failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadError {
    /// The read waits. `row` is the row it waits on, where persist names one.
    Waiting { what: String, row: Option<String> },
    /// The read failed.
    Failed(String),
}

impl std::fmt::Display for ReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Waiting { what, row: Some(r) } => write!(f, "{what} (waits on row {r})"),
            Self::Waiting { what, row: None } => write!(f, "{what} (waits)"),
            Self::Failed(e) => f.write_str(e),
        }
    }
}

/// Persist's ask errors, read as a wait where they are one: `UndecidedAt`
/// (63.3.1, naming the row the root reader waits on), `Undecided` (63.3.0's
/// shape of the same, naming none) and `Waiting` (rows not held).
fn from_ask(what: &str, e: ciris_persist::ask::seats::AskError) -> ReadError {
    use ciris_persist::ask::seats::AskError;
    let row = match &e {
        AskError::UndecidedAt { row, .. } => Some(Some(row.hex())),
        AskError::Undecided { .. } => Some(None),
        AskError::Waiting { lacks, not_presentable } => {
            Some(lacks.iter().chain(not_presentable.iter().map(|(id, _)| id)).min().map(|r| r.hex()))
        }
        _ => None,
    };
    match row {
        Some(row) => ReadError::Waiting { what: format!("{what}: {e}"), row },
        None => ReadError::Failed(format!("{what}: {e}")),
    }
}

/// The root lane's errors, read as a wait where it names the row it waits on.
fn from_root(what: &str, e: ciris_persist::ask::root::RootError) -> ReadError {
    match e.waited_row() {
        Some(r) => ReadError::Waiting { what: format!("{what}: {e}"), row: Some(r.hex()) },
        None => ReadError::Failed(format!("{what}: {e}")),
    }
}

/// The body every read answers while it waits: the row named, nothing listed.
fn waits_on(e: &ReadError) -> Value {
    match e {
        ReadError::Waiting { what, row } => json!({ "row": row, "what": what }),
        ReadError::Failed(_) => Value::Null,
    }
}

fn rfc3339_ms(ms: u64) -> Value {
    chrono::DateTime::from_timestamp_millis(i64::try_from(ms).unwrap_or(0))
        .map_or(Value::Null, |t| json!(t.to_rfc3339()))
}

/// The wire spelling the app's `InvocationKind.fromWire` reads
/// (CSD-067 `accord:invocation`).
fn wire_kind(k: AccordEventKind) -> &'static str {
    match k {
        AccordEventKind::Halt => "CONSTITUTIONAL",
        AccordEventKind::Drill => "drill",
        AccordEventKind::Notify => "notify",
        AccordEventKind::Confirmed => "lifecycle:confirmed",
        AccordEventKind::Resume => "lifecycle:active",
    }
}

fn short_kind(k: AccordEventKind) -> &'static str {
    match k {
        AccordEventKind::Halt => "halt",
        AccordEventKind::Drill => "drill",
        AccordEventKind::Notify => "notify",
        AccordEventKind::Confirmed => "confirmed",
        AccordEventKind::Resume => "resume",
    }
}

/// One history event as the routes answer it.
fn event_json(e: &AccordEvent) -> Value {
    let mut v = json!({
        "row_id": e.row.hex(),
        "kind": short_kind(e.kind),
        "invocation_kind": wire_kind(e.kind),
        "signer": e.signer,
        "signer_holder": e.signer_holder,
        "asserted_at_ms": e.asserted_at_ms,
        "asserted_at": rfc3339_ms(e.asserted_at_ms),
        "accord_root": e.accord_root,
        "withdrawn": e.withdrawn,
    });
    if e.kind == AccordEventKind::Halt {
        if let Some(o) = v.as_object_mut() {
            o.insert("in_force_here".into(), json!(e.in_force_here));
            o.insert("standing_reading".into(), json!(STANDING_READING));
        }
    }
    v
}

/// The keys in `who` that were asked about.
fn asked_among(who: &[String], asked: &BTreeSet<String>) -> Vec<String> {
    who.iter().filter(|k| asked.contains(*k)).cloned().collect()
}

/// One row of [`Engine::pending_for`] as the waiting read names it.
fn pending_entry(p: &PendingVoice, asked: &BTreeSet<String>) -> Option<Value> {
    let (kind, extra) = match &p.kind {
        PendingKind::RootGrant { scope, projects } => ("root_grant", json!({ "scope": scope, "projects": projects })),
        PendingKind::AccordLifecycle { kind, halt } => (
            "accord_lifecycle",
            json!({
                "lifecycle": kind,
                "invocation_kind": format!("lifecycle:{kind}"),
                "names_halt": halt.as_ref().map(|h| h.hex()),
            }),
        ),
        PendingKind::OwnerBinding { subject, owner } => ("owner_binding", json!({ "subject": subject, "owner": owner })),
        PendingKind::SuccessorBundle { version } => ("successor_bundle", json!({ "version": version })),
        // Persist names no one who may voice such a row and never lists it.
        PendingKind::Other => return None,
    };
    let mut v = json!({
        "kind": kind,
        "row": p.row.hex(),
        "family": p.family,
        "act": "voice",
        "voices_held": p.voices_held,
        "voices_needed": p.voices_needed,
        "who_may_act": p.who_may_voice,
        "for": asked_among(&p.who_may_voice, asked),
    });
    if let (Some(o), Some(x)) = (v.as_object_mut(), extra.as_object()) {
        for (k, val) in x {
            o.insert(k.clone(), val.clone());
        }
    }
    Some(v)
}

/// The counted pipeline grants whose grantee's owner is `owner` and that the
/// owner has not accepted (CC 3.1.2.1: such a grant confers nothing until
/// then). Every judgement is persist's: the grant's count
/// (`ask::root::grant_in_force`), the acceptance
/// (`ask::accord_root::grant_confers_accepted`, which answers `NotAccepted`)
/// and the grantee's owner (`ask::accord_root::owner_of`). A grant whose
/// reading cannot be made is left out, as persist's own pending read leaves
/// such a row out.
async fn grants_awaiting_acceptance(engine: &Engine, owner: &str) -> Result<Vec<Value>, ReadError> {
    use ciris_persist::ask::accord_root::{self, GrantRefusal};
    use ciris_persist::ask::{root, rows, seats};
    let dir = engine.federation_directory();
    let reader = engine
        .node_root_reader()
        .await
        .map_err(|e| from_root("the node's root reader", e))?;
    let grants = rows::rows_by_family(dir.as_ref(), ciris_persist::present::root::GRANT_FAMILY)
        .await
        .map_err(|e| ReadError::Failed(format!("the held root grants: {e}")))?;
    let mut out = Vec::new();
    for id in grants {
        let Ok(g) = root::grant_in_force(dir.as_ref(), reader.as_ref(), &id).await else {
            continue;
        };
        // Short of its count it waits on the holders, and `pending_for`
        // lists it to them; acceptance comes after the count is met.
        if g.in_force.is_err() {
            continue;
        }
        let why = match accord_root::grant_confers_accepted(dir.as_ref(), reader.as_ref(), &id, &g.duty, None).await {
            Err(GrantRefusal::NotAccepted(why)) => why,
            _ => continue,
        };
        let Ok(reading) = accord_root::owner_of(dir.as_ref(), &g.to, seats::Reader::Everyone).await else {
            continue;
        };
        if reading.owner.as_deref() != Some(owner) {
            continue;
        }
        out.push(json!({
            "kind": "grant_acceptance",
            "row": id.hex(),
            "family": ciris_persist::present::root::GRANT_FAMILY,
            "act": "accept",
            "grantee": g.to,
            "scope": g.duty,
            "projects": g.projects,
            "who_may_act": [owner],
            "for": [owner],
            "why": why,
        }));
    }
    Ok(out)
}

/// **The holder's keys `person` has signed with on this device.** An accord holder's key is
/// not the person's own, and nothing on record says whose it is. Who ran a drill or answered
/// a halt here holds that key, so what waits on it is told to them from then on.
#[must_use]
pub fn holder_keys_of(person: &str) -> BTreeSet<String> {
    crate::own_facts::kept::here().get(crate::own_facts::kept::HOLDER_KEYS, person).unwrap_or_default()
}

/// `holder` signed here, over `person`'s own session.
pub(crate) fn holds(person: &str, holder: &str) {
    let mut all = holder_keys_of(person);
    if all.len() < MAX_KEYS && all.insert(holder.to_owned()) {
        crate::own_facts::kept::here().put(crate::own_facts::kept::HOLDER_KEYS, person, &all);
    }
}

/// **Every row that waits on a key in `keys` or on `owner`**, each naming the
/// row, the act it waits for and who may give it:
///
/// - `accord_invocation`: the halt this node holds in force, which any holder
///   in force may answer (confirm or resume); listed when a holder is asked;
/// - `accord_lifecycle`, `root_grant`, `successor_bundle`, `owner_binding`:
///   persist's `pending_for` (a voice short of its count, or the bound key's
///   voice on a binding);
/// - `grant_acceptance`: a counted pipeline grant waiting for `owner`.
///
/// A met count leaves the list (persist lists only what is short).
///
/// # Errors
/// A read that could not be made, named. Never an empty list for that.
pub async fn waiting_for(engine: &Engine, owner: Option<&str>, keys: &BTreeSet<String>) -> Result<Vec<Value>, ReadError> {
    let mut asked = keys.clone();
    if let Some(o) = owner {
        asked.insert(o.to_owned());
    }
    let holders: Vec<String> = engine
        .accord_holders()
        .await
        .map_err(|e| from_root("the accord holders in force", e))?
        .into_iter()
        .map(|h| h.identity_ref)
        .collect();
    let mut out: Vec<Value> = Vec::new();

    // A halt in force here, which a holder may answer.
    let holders_asked = asked_among(&holders, &asked);
    if !holders_asked.is_empty() {
        let history = engine
            .accord_history(0)
            .await
            .map_err(|e| from_ask("the accord history", e))?;
        for e in history
            .iter()
            .filter(|e| e.kind == AccordEventKind::Halt && e.in_force_here && e.withdrawn != Some(true))
        {
            let mut v = event_json(e);
            if let Some(o) = v.as_object_mut() {
                o.insert("kind".into(), json!("accord_invocation"));
                o.insert("row".into(), json!(e.row.hex()));
                o.insert("act".into(), json!("confirm_or_resume"));
                o.insert("who_may_act".into(), json!(holders));
                o.insert("for".into(), json!(holders_asked));
                o.insert("standing_note".into(), json!(STANDING_NOTE));
            }
            out.push(v);
        }
    }

    // Every held row short of its count that an asked key may voice.
    let pending = engine
        .pending_for(&asked)
        .await
        .map_err(|e| from_ask("the rows waiting on a voice", e))?;
    out.extend(pending.iter().filter_map(|p| pending_entry(p, &asked)));

    // Counted pipeline grants waiting for the owner's acceptance.
    if let Some(o) = owner {
        out.extend(grants_awaiting_acceptance(engine, o).await?);
    }
    Ok(out)
}

/// **The accord's history since `since_ms`** (persist's `accord_history`,
/// oldest first), with the drills and notices again in the app's
/// `AccordEventsResponse` shape (newest first).
///
/// # Errors
/// A read that could not be made, named.
pub async fn history(engine: &Engine, since_ms: u64) -> Result<Value, ReadError> {
    let events = engine
        .accord_history(since_ms)
        .await
        .map_err(|e| from_ask("the accord history", e))?;
    // The app's event cards: `recorded_at` is the signer's stated instant
    // (`instant: asserted_at`); this node keeps no receipt instant per row.
    let card = |e: &AccordEvent, event_type: &str| {
        json!({
            "event_type": event_type,
            "invocation_id": e.row.hex(),
            "recorded_at": rfc3339_ms(e.asserted_at_ms),
            "instant": "asserted_at",
            "signers": [e.signer],
            "quorum_threshold": 1,
            "message": Value::Null,
        })
    };
    let drills: Vec<Value> = events.iter().rev().filter(|e| e.kind == AccordEventKind::Drill).map(|e| card(e, "drill")).collect();
    let announcements: Vec<Value> =
        events.iter().rev().filter(|e| e.kind == AccordEventKind::Notify).map(|e| card(e, "announce")).collect();
    Ok(json!({
        "since_ms": since_ms,
        "events": events.iter().map(event_json).collect::<Vec<_>>(),
        "drills": drills,
        "announcements": announcements,
        "halt_standing": STANDING_NOTE,
    }))
}

/// **The accord's invocations and lifecycle rows** in the app's
/// `AccordInvocationsResponse` shape: each halt, drill and notice (one
/// holder's voice is its count, CC 4.2.1.1), and each lifecycle row with the
/// voices it holds and the count it asks for. A lifecycle row whose count
/// this node no longer reads as short says `quorum_met: true` with the
/// threshold `0` (unknown: the history names one signer per row, not the
/// count).
///
/// # Errors
/// A read that could not be made, named.
pub async fn invocations(engine: &Engine, since_ms: u64) -> Result<Value, ReadError> {
    let holders: Vec<String> = engine
        .accord_holders()
        .await
        .map_err(|e| from_root("the accord holders in force", e))?
        .into_iter()
        .map(|h| h.identity_ref)
        .collect();
    let events = engine
        .accord_history(since_ms)
        .await
        .map_err(|e| from_ask("the accord history", e))?;
    let all_holders: BTreeSet<String> = holders.iter().cloned().collect();
    let short: Vec<PendingVoice> = engine
        .pending_for(&all_holders)
        .await
        .map_err(|e| from_ask("the rows waiting on a voice", e))?
        .into_iter()
        .filter(|p| matches!(p.kind, PendingKind::AccordLifecycle { .. }))
        .collect();
    let mut out = Vec::new();
    for e in &events {
        let one_voice: Vec<String> = if e.signer_holder { vec![e.signer.clone()] } else { Vec::new() };
        let mut v = match e.kind {
            AccordEventKind::Halt | AccordEventKind::Drill | AccordEventKind::Notify => json!({
                "invocation_kind": wire_kind(e.kind),
                "invocation_id": e.row.hex(),
                "quorum_met": e.signer_holder,
                "valid_signers": one_voice,
                "quorum_threshold": 1,
                "roster_member_ids": holders,
            }),
            AccordEventKind::Confirmed | AccordEventKind::Resume => match short.iter().find(|p| p.row == e.row) {
                Some(p) => json!({
                    "invocation_kind": wire_kind(e.kind),
                    "invocation_id": e.row.hex(),
                    "quorum_met": false,
                    "valid_signers": p.voices_held,
                    "quorum_threshold": p.voices_needed,
                    "roster_member_ids": holders,
                    "who_may_voice": p.who_may_voice,
                }),
                None => json!({
                    "invocation_kind": wire_kind(e.kind),
                    "invocation_id": e.row.hex(),
                    "quorum_met": true,
                    "valid_signers": [e.signer],
                    "quorum_threshold": 0,
                    "roster_member_ids": holders,
                }),
            },
        };
        if let (Some(o), Some(x)) = (v.as_object_mut(), event_json(e).as_object()) {
            for (k, val) in x {
                o.entry(k.clone()).or_insert_with(|| val.clone());
            }
        }
        out.push(v);
    }
    Ok(json!({ "invocations": out, "halt_standing": STANDING_NOTE }))
}

#[derive(Clone)]
struct St {
    engine: Arc<Engine>,
}

#[derive(Deserialize, Default)]
struct WaitingQuery {
    /// Identity references, comma separated.
    #[serde(default)]
    keys: Option<String>,
}

#[derive(Deserialize, Default)]
struct SinceQuery {
    #[serde(default)]
    since_ms: Option<u64>,
}

async fn waiting(State(st): State<St>, headers: HeaderMap, Query(q): Query<WaitingQuery>) -> Response {
    use crate::drive_auth::OwnerRefusal;
    let owner = match crate::drive_auth::owner_session(&st.engine, &headers).await {
        Ok(o) => o.key_id,
        Err(OwnerRefusal::Delegated) => {
            return refused(
                StatusCode::FORBIDDEN,
                "accord.delegate_may_not_act",
                "This sign-in acts for the owner, and that doesn't include seeing what's waiting for them. The owner has to sign in themselves.",
            )
        }
        Err(OwnerRefusal::NoOwnerSession) => {
            return refused(
                StatusCode::UNAUTHORIZED,
                "accord.owner_session_required",
                "Only this device's owner can see what's waiting for them. Sign in as the owner.",
            )
        }
    };
    let mut keys = BTreeSet::new();
    for k in q.keys.as_deref().unwrap_or("").split(',').map(str::trim).filter(|k| !k.is_empty()) {
        if !ciris_verify_core::edition2::is_identity_ref(k) {
            return refused(StatusCode::BAD_REQUEST, "accord.bad_request", format!("keys: {k} is not an identity reference"));
        }
        keys.insert(k.to_owned());
    }
    if keys.len() > MAX_KEYS {
        return refused(StatusCode::BAD_REQUEST, "accord.bad_request", format!("keys: at most {MAX_KEYS}"));
    }
    keys.extend(holder_keys_of(&owner));
    match waiting_for(&st.engine, Some(owner.as_str()), &keys).await {
        Ok(w) => Json(json!({
            "answered": true,
            "count": w.len(),
            "waiting": w,
            "owner": owner,
            "keys": keys,
            "halt_standing": STANDING_NOTE,
        }))
        .into_response(),
        // A wait is a state, not a failure: the read names the row it waits
        // on and lists nothing (never an empty list, which would read as
        // "nothing waits"; CSD-149 L4 draws no count for it).
        Err(e @ ReadError::Waiting { .. }) => Json(json!({
            "answered": false,
            "count": Value::Null,
            "waiting": Value::Null,
            "waits_on": waits_on(&e),
            "owner": owner,
            "keys": keys,
        }))
        .into_response(),
        Err(e) => refused(StatusCode::SERVICE_UNAVAILABLE, "accord.waiting_not_read", e),
    }
}

/// A history read that waits answers 409 `accord.history_waiting` with the
/// row named (retry), never a 200: the app decodes a 2xx history with no
/// lists as an empty history (CSD-067 gap `history-absent-drawn-as-none`).
fn history_refused(e: ReadError) -> Response {
    match &e {
        ReadError::Waiting { .. } => {
            let detail = e.to_string();
            tracing::info!(detail = %detail, "accord: a history read waits on a row");
            (
                StatusCode::CONFLICT,
                Json(json!({
                    "error": "accord.history_waiting",
                    "reason_id": "accord.history_waiting",
                    "detail": detail,
                    "waits_on": waits_on(&e),
                })),
            )
                .into_response()
        }
        ReadError::Failed(_) => refused(StatusCode::SERVICE_UNAVAILABLE, "accord.history_not_read", e),
    }
}

async fn events(State(st): State<St>, Query(q): Query<SinceQuery>) -> Response {
    match history(&st.engine, q.since_ms.unwrap_or(0)).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => history_refused(e),
    }
}

async fn invocations_route(State(st): State<St>, Query(q): Query<SinceQuery>) -> Response {
    match invocations(&st.engine, q.since_ms.unwrap_or(0)).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => history_refused(e),
    }
}

/// The routes: `waiting` over the owner's session (it checks the session
/// itself), the history open.
pub fn router(engine: Arc<Engine>) -> Router {
    Router::new()
        .route("/v1/accord/waiting", axum::routing::get(waiting))
        .route("/v1/accord/events", axum::routing::get(events))
        .route("/v1/accord/invocations", axum::routing::get(invocations_route))
        .with_state(St { engine })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_wire_kinds_are_the_ones_the_app_reads() {
        // CSD-067 `accord:invocation`: the app's `InvocationKind.fromWire`.
        assert_eq!(wire_kind(AccordEventKind::Halt), "CONSTITUTIONAL");
        assert_eq!(wire_kind(AccordEventKind::Drill), "drill");
        assert_eq!(wire_kind(AccordEventKind::Notify), "notify");
        assert_eq!(wire_kind(AccordEventKind::Confirmed), "lifecycle:confirmed");
        assert_eq!(wire_kind(AccordEventKind::Resume), "lifecycle:active");
    }

    #[test]
    fn a_halt_in_the_history_is_labelled_this_nodes_reading() {
        use ciris_persist::federation::edition2::names::RowId;
        let e = |kind, in_force_here| AccordEvent {
            row: RowId([7; 32]),
            kind,
            signer: "holder".into(),
            asserted_at_ms: 1_766_000_000_000,
            accord_root: Some("humanity-accord".into()),
            withdrawn: Some(false),
            signer_holder: true,
            in_force_here,
        };
        let halt = event_json(&e(AccordEventKind::Halt, false));
        assert_eq!(halt["in_force_here"], json!(false));
        assert_eq!(halt["standing_reading"], json!("this_node"));
        assert!(halt.get("lapsed").is_none(), "never a plain lapsed: {halt}");
        let drill = event_json(&e(AccordEventKind::Drill, false));
        assert!(drill.get("in_force_here").is_none(), "a drill has no standing: {drill}");
        assert!(drill["asserted_at"].is_string());
    }

    #[test]
    fn a_read_that_waits_names_the_row_and_is_no_failure() {
        use ciris_persist::ask::seats::AskError;
        use ciris_persist::federation::edition2::names::RowId;
        // persist 63.3.1: the root reader's wait names its row.
        let e = from_ask("the rows waiting on a voice", AskError::UndecidedAt { what: "the reader waits", row: RowId([5; 32]) });
        assert!(matches!(&e, ReadError::Waiting { row: Some(r), .. } if *r == RowId([5; 32]).hex()), "{e:?}");
        assert_eq!(waits_on(&e)["row"], json!(RowId([5; 32]).hex()));
        // 63.3.0's shape of the same names no row, and is still a wait.
        let e = from_ask("x", AskError::Undecided { what: "the reader cannot be read" });
        assert!(matches!(e, ReadError::Waiting { row: None, .. }), "{e:?}");
        let e = from_ask("x", AskError::SelfScoring);
        assert!(matches!(e, ReadError::Failed(_)), "{e:?}");
    }

    #[test]
    fn a_pending_row_names_who_may_act_and_who_was_asked() {
        use ciris_persist::federation::edition2::names::RowId;
        let p = PendingVoice {
            row: RowId([9; 32]),
            family: "f".into(),
            kind: PendingKind::SuccessorBundle { version: 3 },
            voices_held: vec!["a".into()],
            voices_needed: 2,
            who_may_voice: vec!["b".into(), "c".into()],
        };
        let asked: BTreeSet<String> = ["c".to_owned(), "z".to_owned()].into_iter().collect();
        let v = pending_entry(&p, &asked).expect("listed");
        assert_eq!(v["kind"], "successor_bundle");
        assert_eq!(v["version"], 3);
        assert_eq!(v["for"], json!(["c"]));
        assert_eq!(v["who_may_act"], json!(["b", "c"]));
        let other = PendingVoice { kind: PendingKind::Other, ..p };
        assert!(pending_entry(&other, &asked).is_none());
    }
}
