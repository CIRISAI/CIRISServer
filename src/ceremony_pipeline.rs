//! `/v1/ceremony/pipeline/*` — drafting and keeping the rows that grant a
//! CI pipeline (0.7.0; Eric's ceremony of 2026-12-14). LOOPBACK ONLY: an
//! operator on the ceremony node's host.
//!
//! A build row stands only when its pipeline key holds `infra:attest` for the
//! project (CC 3.1.2.1): the key's own record, the owner's binding of it at
//! federation (voiced by the key), a pipeline grant voiced by a strict
//! majority of the accord holders, and the owner's acceptance of that grant.
//! These routes draft each row and keep what is signed; nobody signs here.
//! The owner and the pipeline keys sign with `ciris-server ceremony
//! sign-draft`, the holders with `genesis-ceremony sign-draft`.
//!
//! | route | answers |
//! |---|---|
//! | `POST key-record-draft {ed25519_pub_hex, mldsa65_pub_hex}` | the key's own `key:record` draft (`node`, one year) |
//! | `POST binding-draft {pipeline, owner}` | the owner binding draft at federation with `infra:attest` |
//! | `POST grant-draft {pipeline, project, holder}` | the pipeline grant draft for the first holder |
//! | `POST voice-draft {statement, voicer}` | the further-voice draft of a signed row for another signer |
//! | `POST acceptance-draft {owner, grant_row}` | the owner's acceptance draft of a held grant |
//! | `POST statements {statements, door}` | keeps signed rows (`door`: put, voice or owner_binding) |
//! | `GET holders` | the accord holders of the genesis in force |
//! | `POST seat-drafts {dial_hints, valid_until_ms?}` | THIS node's seat `key:record` and seat binding, signed by this node, for a later bundle that seats it |
//!
//! `pipeline`, `owner`, `holder`, `voicer`: identity references.
use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use ciris_persist::ask::produce::{further_voice, pipeline_grant, BindingScope, Pen};
use ciris_persist::federation::edition2::emit::key_record_draft;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::Engine;
use serde::Deserialize;
use serde_json::json;

/// A pipeline key's record lives at most one year (CC 2.4.1.1).
const ONE_YEAR_MS: u64 = 365 * 24 * 3600 * 1000;
/// The one scope a pipeline is granted.
const SCOPE: &str = "infra:attest";

type St = Arc<Engine>;

fn refuse(code: StatusCode, reason_id: &'static str, detail: impl std::fmt::Display) -> Response {
    crate::auth::refusal::refuse_detail(code, reason_id, "The ceremony step couldn't be done.", detail)
}

fn bad(detail: impl std::fmt::Display) -> Response {
    refuse(StatusCode::BAD_REQUEST, "ceremony.bad_request", detail)
}

fn refused(detail: impl std::fmt::Display) -> Response {
    refuse(StatusCode::CONFLICT, "ceremony.refused", detail)
}

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0)
}

fn unhex(field: &str, s: &str) -> Result<Vec<u8>, Response> {
    hex::decode(s.trim()).map_err(|e| bad(format!("{field}: {e}")))
}

fn body<T: serde::de::DeserializeOwned>(b: &[u8]) -> Result<T, Response> {
    serde_json::from_slice(b).map_err(bad)
}

fn pen(field: &str, iss: &str) -> Result<Pen, Response> {
    Pen::from_identity_ref(iss.trim()).ok_or_else(|| bad(format!("{field}: not an identity reference")))
}

fn draft_answer(d: &ciris_persist::federation::edition2::emit::Draft, extra: serde_json::Value) -> Response {
    let mut v = json!({ "draft": d.to_json() });
    if let (Some(o), Some(e)) = (v.as_object_mut(), extra.as_object()) {
        o.extend(e.clone());
    }
    Json(v).into_response()
}

#[derive(Deserialize)]
struct KeyRecordBody {
    ed25519_pub_hex: String,
    mldsa65_pub_hex: String,
    /// `node` (default: a pipeline key, valid one year) or `user` (a
    /// person's key: no end, CC 2.4.1.1).
    #[serde(default)]
    identity_type: Option<String>,
}

async fn key_record(State(_e): State<St>, b: axum::body::Bytes) -> Response {
    let req: KeyRecordBody = match body(&b) {
        Ok(r) => r,
        Err(r) => return r,
    };
    let (ed, ml) = match (unhex("ed25519_pub_hex", &req.ed25519_pub_hex), unhex("mldsa65_pub_hex", &req.mldsa65_pub_hex)) {
        (Ok(e), Ok(m)) => (e, m),
        (Err(r), _) | (_, Err(r)) => return r,
    };
    // The composite public key is mldsaPK || ed25519PK.
    let mut pk = ml;
    pk.extend_from_slice(&ed);
    let key = match ciris_crypto::composite::CompositePublicKey::from_bytes(&pk) {
        Ok(k) => k,
        Err(e) => return bad(format!("not a composite key: {e}")),
    };
    let at = now_ms();
    let kind = req.identity_type.as_deref().unwrap_or("node");
    let until = match kind {
        "node" => Some(at + ONE_YEAR_MS),
        "user" => None,
        other => return bad(format!("identity_type {other:?}: node or user")),
    };
    match key_record_draft(&key, &[kind], at, until, None) {
        Ok(d) => draft_answer(&d, json!({ "asserted_at_ms": at, "valid_until_ms": until })),
        Err(e) => bad(format!("{e:?}")),
    }
}

#[derive(Deserialize)]
struct BindingBody {
    pipeline: String,
    owner: String,
}

async fn binding(State(e): State<St>, b: axum::body::Bytes) -> Response {
    let req: BindingBody = match body(&b) {
        Ok(r) => r,
        Err(r) => return r,
    };
    let (pipe, owner) = match (pen("pipeline", &req.pipeline), pen("owner", &req.owner)) {
        (Ok(p), Ok(o)) => (p, o),
        (Err(r), _) | (_, Err(r)) => return r,
    };
    match e
        .owner_binding_draft(&pipe.iss, &[SCOPE.to_owned()], &owner.iss, &hex::encode(owner.kid), &BindingScope::Federation, None, now_ms())
        .await
    {
        Ok(d) => draft_answer(&d, json!({})),
        Err(err) => refused(format!("the binding draft: {err:?}")),
    }
}

#[derive(Deserialize)]
struct GrantBody {
    pipeline: String,
    project: String,
    holder: String,
}

async fn grant(State(e): State<St>, b: axum::body::Bytes) -> Response {
    let req: GrantBody = match body(&b) {
        Ok(r) => r,
        Err(r) => return r,
    };
    let holder = match pen("holder", &req.holder) {
        Ok(p) => p,
        Err(r) => return r,
    };
    // The bundle in force for this node's reader, as the registry names it.
    let bundle = match crate::registry_builds::bundle_in_force_for_node(&e).await {
        Ok(Some(b)) => b,
        Ok(None) => return refused("no genesis in force on this node"),
        Err(err) => return refuse(StatusCode::SERVICE_UNAVAILABLE, "ceremony.refused", format!("{err:?}")),
    };
    match pipeline_grant(&holder, req.pipeline.trim(), &[SCOPE], &[req.project.trim()], &bundle, now_ms()) {
        Ok(d) => draft_answer(&d, json!({ "bundle": hex::encode(bundle) })),
        Err(err) => bad(format!("{err:?}")),
    }
}

#[derive(Deserialize)]
struct VoiceBody {
    statement: String,
    voicer: String,
}

async fn voice(State(_e): State<St>, b: axum::body::Bytes) -> Response {
    let req: VoiceBody = match body(&b) {
        Ok(r) => r,
        Err(r) => return r,
    };
    let (s, v) = match (unhex("statement", &req.statement), pen("voicer", &req.voicer)) {
        (Ok(s), Ok(v)) => (s, v),
        (Err(r), _) | (_, Err(r)) => return r,
    };
    match further_voice(&s, &v) {
        Ok(d) => draft_answer(&d, json!({ "of_row": RowId::of_statement(&s).map(|r| r.hex()) })),
        Err(err) => bad(format!("{err:?}")),
    }
}

#[derive(Deserialize)]
struct AcceptBody {
    owner: String,
    grant_row: String,
}

async fn acceptance(State(e): State<St>, b: axum::body::Bytes) -> Response {
    let req: AcceptBody = match body(&b) {
        Ok(r) => r,
        Err(r) => return r,
    };
    let owner = match pen("owner", &req.owner) {
        Ok(p) => p,
        Err(r) => return r,
    };
    match e.grant_acceptance_draft(&owner.iss, &hex::encode(owner.kid), req.grant_row.trim()).await {
        Ok(d) => draft_answer(&d, json!({})),
        Err(err) => refused(format!("the acceptance draft: {err:?}")),
    }
}

#[derive(Deserialize)]
struct StatementsBody {
    statements: Vec<String>,
    /// Which door: `put` (default: a row of its own), `voice` (a further
    /// signer's voice) or `owner_binding` (the owner's binding, which
    /// persist admits through its own door).
    #[serde(default)]
    door: Option<String>,
}

async fn statements(State(e): State<St>, b: axum::body::Bytes) -> Response {
    let req: StatementsBody = match body(&b) {
        Ok(r) => r,
        Err(r) => return r,
    };
    let mut out = Vec::new();
    for (i, h) in req.statements.iter().enumerate() {
        let s = match unhex(&format!("statements[{i}]"), h) {
            Ok(v) => v,
            Err(r) => return r,
        };
        let row = RowId::of_statement(&s).map(|r| r.hex());
        let res = match req.door.as_deref().unwrap_or("put") {
            "voice" => e.submit_voice(&s).await.map(|o| format!("{o:?}")),
            "owner_binding" => e.submit_owner_binding(&s).await.map(|o| format!("{o:?}")),
            "put" => e.put_edition2_statement(&s, None).await.map(|o| format!("{o:?}")),
            other => return bad(format!("door {other:?}: put, voice or owner_binding")),
        };
        match res {
            Ok(o) => out.push(json!({ "row": row, "outcome": o })),
            Err(err) => out.push(json!({ "row": row, "refused": format!("{err:?}") })),
        }
    }
    crate::mesh_runtime::wake_store().await;
    tracing::info!(n = out.len(), door = req.door.as_deref().unwrap_or("put"), "ceremony: signed rows kept");
    Json(json!({ "results": out })).into_response()
}

/// `GET holders`: the accord holders of the genesis in force (identity
/// references), so the ceremony checks that whoever signs a grant is one.
async fn holders(State(e): State<St>) -> Response {
    match e.genesis_in_force().await {
        Ok(g) => Json(json!({
            "holders": g.holders().iter().map(|h| h.identity_ref.clone()).collect::<Vec<_>>(),
            "bundle": g.head.as_ref().map(|h| hex::encode(h.object_id)),
        }))
        .into_response(),
        Err(err) => refuse(StatusCode::SERVICE_UNAVAILABLE, "ceremony.refused", format!("{err:?}")),
    }
}

#[derive(Deserialize)]
struct DialHint {
    /// `tcp` or `udp`.
    kind: String,
    host: String,
    port: u16,
}

#[derive(Deserialize)]
struct SeatDraftsBody {
    /// Most preferred first; at least one `tcp`; at most eight.
    dial_hints: Vec<DialHint>,
    /// The record's end (at most one year on, the default).
    #[serde(default)]
    valid_until_ms: Option<u64>,
}

/// `POST seat-drafts`: the two rows a LATER genesis bundle needs to seat this
/// node (CC 2.6.1.11), signed here by this node's own key, which never leaves
/// the host: its `key:record` (`node`, at most one year) and its seat binding
/// (`identity:occurrence`, `device_class` server, the transport its mesh runs
/// on, both X-Wing keys, the signed dial hints). Both state `cohort_scope`
/// federation: only a lineage's FIRST bundle places the rows it names, a row
/// a later bundle adds states its own placement (Persist, 2026-12-14). The
/// rows are answered, not kept: the bundle's import puts them. Refused on a
/// node whose engine key is not the node key (a split home), and before the
/// mesh has started (no transport to bind).
async fn seat_drafts(State(e): State<St>, b: axum::body::Bytes) -> Response {
    use ciris_persist::ceremony::Hint;
    let req: SeatDraftsBody = match body(&b) {
        Ok(r) => r,
        Err(r) => return r,
    };
    if req.dial_hints.is_empty() || req.dial_hints.len() > 8 {
        return bad("dial_hints: one to eight, most preferred first");
    }
    let mut hints = Vec::with_capacity(req.dial_hints.len());
    for (i, h) in req.dial_hints.iter().enumerate() {
        if h.port == 0 || h.host.trim().is_empty() {
            return bad(format!("dial_hints[{i}]: a host and a port that is not 0"));
        }
        hints.push(match h.kind.as_str() {
            "tcp" => Hint::Tcp { host: h.host.trim().to_owned(), port: h.port },
            "udp" => Hint::Udp { host: h.host.trim().to_owned(), port: h.port },
            other => return bad(format!("dial_hints[{i}]: kind {other:?} is not tcp or udp")),
        });
        if let Err(err) = ciris_verify_core::edition2::fedcode::hint_parts(&hints[i]) {
            return bad(format!("dial_hints[{i}]: {}", err.token()));
        }
    }
    if !hints.iter().any(|h| matches!(h, Hint::Tcp { .. })) {
        return bad("dial_hints: a seat needs at least one tcp hint");
    }
    let Some(transport) = crate::mesh_runtime::own_bind_transport() else {
        tracing::info!("ceremony: the mesh has not started, so this node has no transport to bind");
        return refuse(StatusCode::SERVICE_UNAVAILABLE, "ceremony.mesh_not_running", "This device isn't connected to the network yet. Try again in a moment.");
    };
    let signer = match e.composite_signer("ceremony_seat") {
        Ok(s) => s,
        Err(err) => return refuse(StatusCode::SERVICE_UNAVAILABLE, "ceremony.refused", format!("this node's key: {err}")),
    };
    let key = match ciris_persist::federation::edition2::produce::composite_public_key(signer).await {
        Ok(k) => k,
        Err(err) => return refuse(StatusCode::SERVICE_UNAVAILABLE, "ceremony.refused", format!("this node's composite key: {err}")),
    };
    let iref = ciris_persist::ceremony::identity_ref_of(&key);
    match crate::node_key::this_node_id(&e).await {
        Ok(node) if node == iref => {},
        Ok(node) => return refused(format!("this engine signs as {iref}, not as the node {node}: run seat-drafts on a bare node")),
        Err(err) => return refuse(StatusCode::SERVICE_UNAVAILABLE, "ceremony.refused", format!("this node's id: {err}")),
    }
    let now = now_ms();
    let until = req.valid_until_ms.unwrap_or(now + ONE_YEAR_MS);
    if until <= now || until > now + ONE_YEAR_MS {
        return bad("valid_until_ms: after now and at most one year on (CC 2.4.1.1)");
    }
    match seat_rows(&e, &key, transport, hints, now, until).await {
        Ok(v) => Json(v).into_response(),
        Err(r) => r,
    }
}

/// The seat's two rows under `key` (this engine's), signed here: the
/// answer of [`seat_drafts`] once its inputs are checked.
///
/// # Errors
/// A draft the producers refuse (400) or a signing failure (503).
pub async fn seat_rows(
    e: &Engine,
    key: &ciris_persist::ceremony::CompositePublicKey,
    transport: ciris_persist::ceremony::BindTransport,
    hints: Vec<ciris_persist::ceremony::Hint>,
    now: u64,
    until: u64,
) -> Result<serde_json::Value, Response> {
    use ciris_persist::ceremony::{
        check_seat_binding, later_seat_binding_draft, later_seat_key_record_draft, row_id_of, seat_binding_draft,
        seat_key_record_draft,
    };
    let iref = ciris_persist::ceremony::identity_ref_of(key);
    // A seat a LATER bundle adds states its own placement (`cohort_scope`
    // federation, persist 63.1's later-seat drafts); a seat of the first
    // bundle states none. Later whenever this node already has a genesis.
    let later = match e.genesis_in_force().await {
        Ok(g) => g.head.is_some(),
        Err(err) => return Err(refuse(StatusCode::SERVICE_UNAVAILABLE, "ceremony.refused", format!("read the genesis in force: {err}"))),
    };
    let rec_draft = if later {
        later_seat_key_record_draft(key, now, Some(until))
    } else {
        seat_key_record_draft(key, now, Some(until))
    }
    .map_err(|err| bad(format!("seat record: {err}")))?;
    let rec_id = row_id_of(&rec_draft).ok_or_else(|| bad("seat record: no row id"))?;
    let bind_draft = if later {
        later_seat_binding_draft(key, &rec_id, now, transport, hints)
    } else {
        seat_binding_draft(key, &rec_id, now, transport, hints)
    }
    .map_err(|err| bad(format!("seat binding: {err}")))?;
    let bind_id = row_id_of(&bind_draft).ok_or_else(|| bad("seat binding: no row id"))?;
    let sign_err = |err: ciris_persist::engine::SignError| refuse(StatusCode::SERVICE_UNAVAILABLE, "ceremony.refused", format!("sign: {err}"));
    let rec = e.sign_draft(&rec_draft).await.map_err(sign_err)?;
    let bind = e.sign_draft(&bind_draft).await.map_err(sign_err)?;
    // The binding's own reading (both X-Wing keys, their separation, the
    // self pair, server class, the record cited); reported, not a gate: the
    // bundle's import is the judge of a later bundle's rows.
    let binding_check = match check_seat_binding(&bind, key, &rec_id) {
        Ok(_) => json!("ok"),
        Err(err) => json!(err.to_string()),
    };
    Ok(json!({
        "seat": iref,
        "record": { "row_id": hex::encode(rec_id), "statement": hex::encode(&rec), "valid_until_ms": until },
        "binding": { "row_id": hex::encode(bind_id), "statement": hex::encode(&bind) },
        "binding_check": binding_check,
        "asserted_at_ms": now,
        "later_bundle": later,
    }))
}

/// The ceremony routes, loopback only.
pub fn router(engine: Arc<Engine>) -> Router {
    use axum::routing::post;
    Router::new()
        .route("/v1/ceremony/pipeline/key-record-draft", post(key_record))
        .route("/v1/ceremony/pipeline/binding-draft", post(binding))
        .route("/v1/ceremony/pipeline/grant-draft", post(grant))
        .route("/v1/ceremony/pipeline/voice-draft", post(voice))
        .route("/v1/ceremony/pipeline/acceptance-draft", post(acceptance))
        .route("/v1/ceremony/pipeline/statements", post(statements))
        .route("/v1/ceremony/pipeline/holders", axum::routing::get(holders))
        .route("/v1/ceremony/pipeline/seat-drafts", post(seat_drafts))
        .layer(axum::middleware::from_fn(crate::auth::loopback::require_loopback))
        .with_state(engine)
}
