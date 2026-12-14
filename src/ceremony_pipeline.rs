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
    let bundle = match e.genesis_in_force().await {
        Ok(g) => match g.head {
            Some(h) => h.object_id,
            None => return refused("no genesis in force on this node"),
        },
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
        .layer(axum::middleware::from_fn(crate::auth::loopback::require_loopback))
        .with_state(engine)
}
