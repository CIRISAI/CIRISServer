//! 0.6 rev 10: an agent's deferral and the identity amendment it may lead to,
//! as persist 62's drafts (`ask::produce::{deferral_request,
//! deferral_response, identity_amendment}`), read back with
//! `ask::reads::deferrals_of`. The 0.5 server's `agent_deferral` ported onto
//! them (CIRISAgent#1316; CC 3.1.9.4, 3.1.5).
//!
//! - `deferral:request:v1`: the agent's own row about itself (`sub` = the
//!   agent, signed by this engine's key, the agent's). Its members are
//!   closed: `deferral_id` and `reason_digest` only (the reason text, the
//!   task and the thought stay local to the agent). It is placed at `self`,
//!   with the agent's steward: the room the matter came up in is not on the
//!   row, whose members would read that the agent deferred (CC 3.1.9,
//!   persist 63.7.0). Where the agent runs in
//!   more than one place ([`crate::agent_places`]), each signs with its own
//!   key and all of them are the one agent; the request cites the row its
//!   owner added the key by, so the answer and the amendment stand on it too.
//! - `deferral:response:{approved|rejected}:v1`: the Wise Authority's answer,
//!   signed by the WA's OWN key: on this node, the node owner's key through
//!   an owner session (`owner_signer_capsule::acquire`). Never the node key,
//!   never a delegated session. `sub` = the agent, `refs.answers` = the
//!   request; `deferral_id` and the placement are the request's.
//!
//! A new request is placed at the steward's own devices: who answers here is this
//! node's owner. The room a matter arose in is not on the row (CC 3.1.9, CC 4.3;
//! persist 63.7.0): "a hard case goes up the chain it came down and to nobody
//! outside it". Until 0.7.10 a request that named one was refused at the door, and
//! the question never reached its person. It crosses to their other devices once
//! their binding of the agent's key is stated ([`crate::agent_places`]).
//! - `identity_amendment:v1`: the agent's own row: `amendment_digest`, the
//!   approving response under `refs.also.cites`, the previous amendment under
//!   `refs.prev` (absent on the base link).
//!
//! # What this module does NOT decide (see `crate::amendment_profile`)
//!
//! Whether an amendment is authorised (its cited response approved, answering
//! this agent's request, with the same `amendment_digest`, in an uncontested
//! and anchored profile chain) is the KERNEL's chain verdict (0.5.7 / 0.6:
//! `profile_contested`, `profile_unanchored`, `amendment_digest_mismatch`).
//! "One approval authorises one amendment" is NOT the rule and is not
//! enforced here. With persist 62.0.2's producers no amendment counts (the response names no `refs.head`). `amendment_digest` is opaque
//! bytes, compared byte for byte by whoever compares it; this module only
//! carries it.

use std::sync::Arc;

use ciris_persist::ask::party;
use ciris_persist::ask::produce::{self as pr, DeferralAnswer, DeferralCell, GroupKind, Pen};
use ciris_persist::ask::rows;
use ciris_persist::federation::edition2::emit::Draft;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::prelude::Engine;
use ciris_verify_core::edition2::{identity_ref, thumbprint, Digest32};

/// `deferral:request:v1`.
pub const DEFERRAL_REQUEST: &str = "deferral:request:v1";
/// `deferral:response:approved:v1`.
pub const DEFERRAL_APPROVED: &str = "deferral:response:approved:v1";
/// `deferral:response:rejected:v1`.
pub const DEFERRAL_REJECTED: &str = "deferral:response:rejected:v1";
/// `identity_amendment:v1`.
pub const IDENTITY_AMENDMENT: &str = "identity_amendment:v1";

// The identity profile (the kernel's chain verdict and the profile digest
// SHA-256(CDE(["CEG-profile/2", [-16, d0], .., [-16, dn]]))) is
// `crate::amendment_profile` (0.6 rev 15, kernel 0.6.2 `amendment::profile`).

/// Why a row was not written. [`Self::reason_id`] is the stable code the
/// agent branches on; it leads every message.
#[derive(Debug)]
pub enum AgentRowError {
    /// An input is malformed (a digest that is not lowercase hex64, an empty id).
    BadInput(String),
    /// The row a response or amendment names is not a held row of the kind needed.
    UnknownDeferral(String),
    /// No session presented for the response.
    NotSignedIn,
    /// A delegated session: answering a deferral is the WA's own act.
    Delegated,
    /// Signed in, but this node holds no key for the resolver (only the
    /// node's owner is a seated WA here).
    ResolverHasNoKey,
    /// The owner exists but has not minted a federation ID yet.
    NoIdentity,
    /// The store's door refused the signed row (a refusal of standing, not an
    /// outage): the row is not written.
    Refused(String),
    /// The draft, the signature or the store failed.
    Store(String),
}

impl AgentRowError {
    /// The stable code.
    #[must_use]
    pub fn reason_id(&self) -> &'static str {
        match self {
            Self::BadInput(_) => "deferral.bad_input",
            Self::UnknownDeferral(_) => "deferral.unknown_request",
            Self::NotSignedIn => "deferral.not_signed_in",
            Self::Delegated => "deferral.delegated",
            Self::ResolverHasNoKey => "deferral.resolver_has_no_key",
            Self::NoIdentity => "deferral.no_identity",
            Self::Refused(_) => "deferral.refused",
            Self::Store(_) => "deferral.store",
        }
    }
}

impl std::fmt::Display for AgentRowError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: ", self.reason_id())?;
        match self {
            Self::BadInput(m) | Self::UnknownDeferral(m) => f.write_str(m),
            Self::NotSignedIn => f.write_str("answering a deferral needs the WA's own session"),
            Self::Delegated => f.write_str(
                "a delegated session cannot answer a deferral: it is the Wise Authority's own act",
            ),
            Self::ResolverHasNoKey => f.write_str(
                "signed in, but this node holds no key for you: only its owner is a seated Wise \
                 Authority here",
            ),
            Self::NoIdentity => f.write_str("the owner has no federation ID yet"),
            Self::Refused(m) => write!(f, "the store refused the row: {m}"),
            Self::Store(m) => write!(f, "store: {m}"),
        }
    }
}

impl std::error::Error for AgentRowError {}

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0)
}

/// A lowercase hex SHA-256 as 32 bytes. Opaque: never interpreted.
fn digest_hex(field: &str, v: &str) -> Result<Digest32, AgentRowError> {
    let ok = v.len() == 64 && v.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    let bytes = ok.then(|| hex::decode(v).ok()).flatten();
    bytes
        .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
        .ok_or_else(|| AgentRowError::BadInput(format!("{field} must be lowercase hex SHA-256 (64 chars), got {v:?}")))
}

fn row_hex(r: &RowId) -> String {
    hex::encode(r.0)
}

fn nonempty(field: &str, v: &str) -> Result<(), AgentRowError> {
    if v.trim().is_empty() {
        Err(AgentRowError::BadInput(format!("{field} is empty")))
    } else {
        Ok(())
    }
}

/// This engine's pen: the agent's key (the engine the agent opened), and the
/// agent it signs as: the one its owner added the key to, else itself.
async fn engine_pen(engine: &Engine) -> Result<Pen, AgentRowError> {
    let signer = engine
        .composite_signer("agent_deferral")
        .map_err(|e| AgentRowError::Store(format!("this engine's key: {e}")))?;
    let key = ciris_persist::federation::edition2::produce::composite_public_key(signer)
        .await
        .map_err(|e| AgentRowError::Store(format!("this engine's composite key: {e}")))?;
    let kid = thumbprint(&key);
    let own = identity_ref(&kid);
    let bound = party::bound_identity(engine.federation_directory().as_ref(), &own)
        .await
        .map_err(|e| AgentRowError::Store(format!("who {own} signs as: {e}")))?;
    Ok(Pen { kid, iss: bound.unwrap_or(own) })
}

/// This engine's own identity reference (the agent's, on an agent install).
///
/// # Errors
/// [`AgentRowError::Store`] when the engine's key cannot be read.
pub async fn own_identity(engine: &Engine) -> Result<String, AgentRowError> {
    Ok(engine_pen(engine).await?.iss)
}

/// A door's answer as the error class the caller sees: the backend, its pool
/// or a verb the store does not build is an outage ([`AgentRowError::Store`]);
/// a row the door finds malformed is bad input; any other refusal is a
/// refusal of standing ([`AgentRowError::Refused`]).
fn put_error(what: &str, e: &ciris_persist::federation::Error) -> AgentRowError {
    use ciris_persist::federation::Error as F;
    let msg = format!("{what}: {} ({e})", e.kind());
    match e {
        F::Backend(_) | F::PoolExhausted { .. } | F::Unsupported { .. } => AgentRowError::Store(msg),
        F::InvalidArgument(_)
        | F::MalformedRow { .. }
        | F::EnvelopeSchemaViolation { .. }
        | F::SetSemanticsUnsorted(_) => AgentRowError::BadInput(msg),
        _ => AgentRowError::Refused(msg),
    }
}

/// Put a signed statement and wake edge.
async fn put(engine: &Engine, st: &[u8], what: &str) -> Result<RowId, AgentRowError> {
    engine
        .put_edition2_statement(st, None)
        .await
        .map_err(|e| put_error(what, &e))?;
    crate::mesh_runtime::wake_store().await;
    RowId::of_statement(st).ok_or_else(|| AgentRowError::Store(format!("{what}: no row id")))
}

async fn sign_as_engine(engine: &Engine, d: &Draft, what: &str) -> Result<RowId, AgentRowError> {
    let st = engine
        .sign_draft(d)
        .await
        .map_err(|e| AgentRowError::Store(format!("{what}: sign: {e}")))?;
    put(engine, &st, what).await
}

/// A held row by id, decoded, with its dimension.
async fn held_row(engine: &Engine, id: &RowId) -> Result<Option<(ciris_persist::federation::edition2::door::AdmittedRow, Option<String>)>, AgentRowError> {
    let voices = engine
        .federation_directory()
        .edition2_voices(id)
        .await
        .map_err(|e| AgentRowError::Store(format!("edition2_voices({}): {e}", row_hex(id))))?;
    let Some(first) = voices.first() else {
        return Ok(None);
    };
    let r = rows::decode_statement(first).map_err(|e| AgentRowError::Store(format!("decode {}: {e}", row_hex(id))))?;
    let dim = r
        .payload
        .get_text(ciris_persist::federation::envelope::paths::DIMENSION)
        .and_then(|v| v.as_text())
        .map(str::to_owned);
    Ok(Some((r, dim)))
}

fn row_id_hex(field: &str, v: &str) -> Result<RowId, AgentRowError> {
    digest_hex(field, v).map(RowId)
}

/// Where the deferral row `payload` is placed. What follows it (the answer, the
/// amendment) goes to the same place.
fn cell_of(payload: &ciris_verify_core::cde::Value) -> DeferralCell<'_> {
    let text = |member: &str| payload.get_text(member).and_then(|v| v.as_text());
    match (text("family_id"), text("community_id")) {
        (Some(id), _) => DeferralCell::SharedWithWiseAuthority { kind: GroupKind::Family, id },
        (None, Some(id)) => DeferralCell::SharedWithWiseAuthority { kind: GroupKind::Community, id },
        (None, None) => DeferralCell::Steward,
    }
}

/// **Sign and store `deferral:request:v1`** with this engine's (the agent's)
/// key. Returns the row id (hex), which the WA's response answers.
///
/// # Errors
/// [`AgentRowError`].
pub async fn emit_deferral_request(
    engine: &Engine,
    deferral_id: &str,
    reason_digest: &str,
) -> Result<String, AgentRowError> {
    nonempty("deferral_id", deferral_id)?;
    let reason = digest_hex("reason_digest", reason_digest)?;
    let pen = engine_pen(engine).await?;
    let added_by: Vec<Digest32> = party::seating_cites(engine.federation_directory().as_ref(), &pen)
        .await
        .map_err(|e| AgentRowError::Store(format!("the row that adds this key to {}: {e}", pen.iss)))?
        .iter()
        .map(|r| r.0)
        .collect();
    let d = pr::deferral_request_citing(&pen, deferral_id, &reason, DeferralCell::Steward, now_ms(), &added_by)
        .map_err(|e| AgentRowError::BadInput(format!("deferral_request: {e}")))?;
    let id = sign_as_engine(engine, &d, DEFERRAL_REQUEST).await?;
    tracing::info!(row = %row_hex(&id), agent = %pen.iss, deferral_id, "deferral:request:v1 signed");
    Ok(row_hex(&id))
}

/// **Sign and store the WA's answer** with the Wise Authority's own pen
/// (`wa`). The caller holds the pen only through the owner's session
/// ([`emit_deferral_response`]); a test may hand the owner's pen directly.
///
/// # Errors
/// [`AgentRowError`].
pub async fn sign_deferral_response(
    engine: &Engine,
    wa: &crate::rooms::Writer,
    request_id: &str,
    approved: bool,
    amendment_digest: Option<&str>,
) -> Result<String, AgentRowError> {
    let req_id = row_id_hex("request_id", request_id)?;
    let amendment = amendment_digest.map(|d| digest_hex("amendment_digest", d)).transpose()?;
    if amendment.is_some() && !approved {
        return Err(AgentRowError::BadInput(
            "a rejection approves no text, so it carries no amendment_digest".to_owned(),
        ));
    }
    let (req, dim) = held_row(engine, &req_id)
        .await?
        .ok_or_else(|| AgentRowError::UnknownDeferral(format!("{request_id} is not a held row")))?;
    if dim.as_deref() != Some(DEFERRAL_REQUEST) {
        return Err(AgentRowError::UnknownDeferral(format!("{request_id} is {dim:?}, not {DEFERRAL_REQUEST}")));
    }
    let deferral_id = req
        .payload
        .get_text("deferral_id")
        .and_then(|v| v.as_text())
        .ok_or_else(|| AgentRowError::UnknownDeferral(format!("{request_id} names no deferral_id")))?
        .to_owned();
    let cell = cell_of(&req.payload);
    let answer = if approved {
        DeferralAnswer::Approved { amendment_digest: amendment.as_ref() }
    } else {
        DeferralAnswer::Rejected
    };
    // 62.0.3 `refs.head`: the row the WA's seat is read at. The request is
    // held and concludes after whatever seats the WA for this agent, so the
    // seat reading (kernel `amendment::profile`) sees it; with no head the
    // answer reads unseated and an amendment it approves is refused.
    let d = pr::deferral_response(&wa.pen, &req.sub, &req_id.0, Some(&req_id.0), &deferral_id, answer, cell, now_ms())
        .map_err(|e| AgentRowError::BadInput(format!("deferral_response: {e}")))?;
    let st = wa.sign(&d).await.map_err(|e| AgentRowError::Store(format!("sign the response: {e}")))?;
    let dimension = if approved { DEFERRAL_APPROVED } else { DEFERRAL_REJECTED };
    let id = put(engine, &st, dimension).await?;
    tracing::info!(row = %row_hex(&id), request = %request_id, wa = %wa.iss(), agent = %req.sub, dimension,
        "the Wise Authority answered a deferral with their own key");
    Ok(row_hex(&id))
}

/// **The WA's answer through the owner's session**: `bearer` is the
/// resolver's session; only the node's owner (not delegated) gets a pen.
/// `user_key_id` / `seed_dir` locate the owner's seed.
///
/// # Errors
/// [`AgentRowError`].
pub async fn emit_deferral_response(
    engine: &Arc<Engine>,
    bearer: Option<&str>,
    user_key_id: &str,
    seed_dir: std::path::PathBuf,
    request_id: &str,
    approved: bool,
    amendment_digest: Option<&str>,
) -> Result<String, AgentRowError> {
    use crate::owner_signer_capsule::{acquire, CapsuleRefusal};
    nonempty("request_id", request_id)?;
    let capsule = acquire(engine, bearer, user_key_id, seed_dir).await.map_err(|r| match r {
        CapsuleRefusal::NotSignedIn => AgentRowError::NotSignedIn,
        CapsuleRefusal::Delegated => AgentRowError::Delegated,
        CapsuleRefusal::NotTheOwner | CapsuleRefusal::Unowned => AgentRowError::ResolverHasNoKey,
        CapsuleRefusal::NoFedIdentity => AgentRowError::NoIdentity,
        CapsuleRefusal::Unavailable(e) => AgentRowError::Store(e),
    })?;
    let wa = crate::rooms::Writer::of(capsule.local_signer_arc())
        .await
        .map_err(|e| AgentRowError::Store(format!("the owner's pen: {e}")))?;
    sign_deferral_response(engine, &wa, request_id, approved, amendment_digest).await
}

/// **Sign and store `identity_amendment:v1`** with this engine's (the
/// agent's) key: `amendment_digest` (opaque), the approving response
/// `authorized_by` (a held `deferral:response:approved:v1`), and `prev`, the
/// amendment it follows (`None` = the base link). It is placed as the response.
/// No authorisation verdict is made here (the kernel's; see the module docs).
///
/// # Errors
/// [`AgentRowError`].
pub async fn emit_identity_amendment(
    engine: &Engine,
    amendment_digest: &str,
    authorized_by: &str,
    prev: Option<&str>,
) -> Result<String, AgentRowError> {
    let digest = digest_hex("amendment_digest", amendment_digest)?;
    let by = row_id_hex("authorized_by", authorized_by)?;
    let prev = match prev.map(str::trim).filter(|p| !p.is_empty()) {
        None => None,
        // A template is not a row. On 62 the base link is itself a row
        // (CC 2.7.11): an identity_amendment with no prev whose
        // amendment_digest is the template manifest's digest, citing the
        // owner's approval of it. The first amendment names THAT row as prev.
        // Writing this one with no prev would make an amendment read as a
        // base link, so it is refused.
        Some(p) if p.starts_with("template:") => {
            return Err(AgentRowError::BadInput(format!(
                "prev {p:?}: a template base is not a row; write the base link first (an \
                 identity_amendment with no prev, amendment_digest = the template manifest's \
                 digest, authorized by the owner's approval) and name that row as prev"
            )))
        }
        Some(p) => Some(row_id_hex("prev", p)?),
    };
    let (resp, dim) = held_row(engine, &by)
        .await?
        .ok_or_else(|| AgentRowError::UnknownDeferral(format!("{authorized_by} is not a held row")))?;
    if dim.as_deref() != Some(DEFERRAL_APPROVED) {
        return Err(AgentRowError::UnknownDeferral(format!("{authorized_by} is {dim:?}, not {DEFERRAL_APPROVED}")));
    }
    let cell = cell_of(&resp.payload);
    let pen = engine_pen(engine).await?;
    let d = pr::identity_amendment(&pen, &digest, &by.0, prev.as_ref().map(|p| &p.0), cell, now_ms())
        .map_err(|e| AgentRowError::BadInput(format!("identity_amendment: {e}")))?;
    let id = sign_as_engine(engine, &d, IDENTITY_AMENDMENT).await?;
    tracing::info!(row = %row_hex(&id), agent = %pen.iss, authorized_by, "identity_amendment:v1 signed");
    Ok(row_hex(&id))
}

/// The deferral rows held about `agent` (this engine's agent when `None`):
/// `{agent, requests, responses, amendments}`, row ids in hex.
///
/// # Errors
/// [`AgentRowError::Store`].
pub async fn deferrals_of(engine: &Engine, agent: Option<&str>) -> Result<serde_json::Value, AgentRowError> {
    let agent = match agent.map(str::trim) {
        Some(a) if ciris_verify_core::edition2::identity_ref_thumbprint(a).is_none() => {
            return Err(AgentRowError::BadInput(format!(
                "agent {a:?} is not an identity reference (urn:ietf:params:oauth:ckt:sha-256:...)"
            )))
        }
        Some(a) => a.to_owned(),
        None => engine_pen(engine).await?.iss,
    };
    let dir = engine.federation_directory();
    let d = ciris_persist::ask::reads::deferrals_of(dir.as_ref(), &agent)
        .await
        .map_err(|e| AgentRowError::Store(format!("deferrals_of({agent}): {e}")))?;
    let hexes = |v: &[RowId]| v.iter().map(row_hex).collect::<Vec<_>>();
    Ok(serde_json::json!({
        "agent": agent,
        "requests": hexes(&d.requests),
        "responses": hexes(&d.responses),
        "amendments": hexes(&d.amendments),
    }))
}

/// Each row id (hex) as the held row: `{row, dimension, iss, sub, author,
/// asserted_at_ms, deferral_id, reason_digest, amendment_digest, answers,
/// cites, prev, room}` (digests in hex), or `null` when not held.
///
/// # Errors
/// [`AgentRowError`].
pub async fn deferral_rows(engine: &Engine, ids: &[String]) -> Result<Vec<serde_json::Value>, AgentRowError> {
    use ciris_verify_core::cde::Value;
    fn digest(v: Option<&Value>) -> Option<String> {
        // A hash digest is `[-16, bytes]`; a row reference may wrap one.
        let a = v?.as_array()?;
        match a {
            [_, inner] if inner.as_array().is_some() => digest(Some(inner)),
            [_, b] => b.as_bytes().map(hex::encode),
            _ => None,
        }
    }
    let mut out = Vec::new();
    for id in ids {
        let rid = row_id_hex("id", id)?;
        let Some((r, dim)) = held_row(engine, &rid).await? else {
            out.push(serde_json::Value::Null);
            continue;
        };
        let p = &r.payload;
        let refs = p.get_text("refs");
        let cites: Vec<String> = refs
            .and_then(|x| x.get_text("also"))
            .and_then(|x| x.get_text("cites"))
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(|c| digest(Some(c))).collect())
            .unwrap_or_default();
        out.push(serde_json::json!({
            "row": id,
            "dimension": dim,
            "iss": r.iss,
            "sub": r.sub,
            "author": r.author,
            "asserted_at_ms": r.asserted_at_ms,
            "deferral_id": p.get_text("deferral_id").and_then(Value::as_text),
            "reason_digest": digest(p.get_text("reason_digest")),
            "amendment_digest": digest(p.get_text("amendment_digest")),
            "answers": digest(refs.and_then(|x| x.get_text("answers"))),
            "cites": cites,
            "prev": digest(refs.and_then(|x| x.get_text("prev"))),
            "room": p.get_text("community_id").and_then(Value::as_text),
        }));
    }
    Ok(out)
}
