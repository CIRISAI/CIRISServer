//! **A drill or a halt signed from a holder's own device** (0.7.7;
//! CIRISServer#1049, part of #1045).
//!
//! `POST /v1/accord/drill` and `/halt` open the holder's token on the node
//! itself through PKCS#11, which a phone's embedded node cannot do. These
//! routes split the act in two, over the owner's session (the holder signs in
//! on their own device as its owner), never loopback only:
//!
//! 1. **Draft** (`POST /v1/accord/{drill,halt}/draft {holder | ed25519_public_hex}`):
//!    the node drafts the invocation with persist (`halt::invocation_draft`,
//!    through [`crate::accord_invoke::draft_for_kid`]) for a holder the trust
//!    root seats, and answers the exact bytes the token signs: the message
//!    representative `M'` of the draft (CC 2.6.1.7), with what the person must
//!    be shown (kind, target, expiry). The draft is kept here, under a
//!    `draft_id`, until it is submitted or its window ends.
//! 2. **Submit** (`POST /v1/accord/{drill,halt}/submit`): the Ed25519
//!    signature the token made over `M'`, the slot's public key, and the
//!    holder's ML-DSA-65 half for this one call. The node checks the
//!    signature under the slot key, checks the slot key and the second half
//!    are the seated holder's, signs the ML-DSA-65 half
//!    (`ciris_crypto::composite::SplitCompositeSigner`), assembles the
//!    composite, and puts the row through the accord door
//!    ([`crate::accord_halt_status::put_row`]) as every accord row is put.
//!
//! Rulings that bind it (owner, 2026-12-20): the second half stays on the
//! holder's USB key; the node assembles; the app holds no key and has no
//! ML-DSA code.
//!
//! **The second half is used for this one call.** It arrives in the request
//! body, is decoded into a zeroizing buffer, signs once and is dropped. It is
//! never written to disk, never logged and never named in an answer: every
//! refusal on its path is a fixed sentence (a decoder's own error can quote
//! the bytes it choked on, so none is passed on), and the node's error-body
//! log (`crate::http_log`) therefore records nothing of it. The request body
//! is parsed from a copy this module scrubs; the buffer the HTTP stack read
//! it into is freed by that stack, unscrubbed.
//!
//! **The wrapped layout is not served yet.** A holder whose second half is
//! the USB-wrapped file (`ciris-keyring` `usb_wrapped_mldsa65`) needs the
//! keyring to open that file from bytes with a wrap-challenge signature made
//! elsewhere; the pinned keyring (v25.2.0) opens it only from a directory and
//! with a signer it calls itself, and keeps the wrap challenge private.
//! Writing the file to disk to open it would break the ruling above, so such
//! a submit is refused by name (`accord.device.wrapped_not_served`). The
//! genesis holders' layout (a plain seed on the stick) is served.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use base64::Engine as _;
use ciris_persist::federation::edition2::emit::Draft;
use ciris_persist::federation::edition2::halt::InvokeKind;
use ciris_persist::prelude::Engine;
use serde::Deserialize;
use serde_json::{json, Value};
use zeroize::{Zeroize, Zeroizing};

/// `features` word: a drill drafted and submitted from a holder's device.
pub const FEATURE_DRILL: &str = "accord:drill:device";
/// `features` word: a halt drafted and submitted from a holder's device.
pub const FEATURE_HALT: &str = "accord:halt:device";

/// At most this many drafts are kept (the oldest is dropped).
const MAX_DRAFTS: usize = 64;

/// A refusal: status, stable id, and a sentence that never carries key
/// material.
#[derive(Debug, Clone)]
pub struct Refusal {
    pub status: StatusCode,
    pub reason_id: &'static str,
    pub detail: String,
}

fn refusal(status: StatusCode, reason_id: &'static str, detail: impl Into<String>) -> Refusal {
    Refusal { status, reason_id, detail: detail.into() }
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        tracing::warn!(reason = self.reason_id, detail = %self.detail, "accord: a device act was not taken");
        (
            self.status,
            Json(json!({ "error": self.reason_id, "reason_id": self.reason_id, "detail": self.detail })),
        )
            .into_response()
    }
}

/// The two acts these routes serve.
fn act_name(kind: InvokeKind) -> &'static str {
    match kind {
        InvokeKind::Constitutional => "halt",
        InvokeKind::Drill => "drill",
        InvokeKind::Notify => "notify",
    }
}

/// What the person is told the act does, before the token is tapped.
fn effect(kind: InvokeKind) -> &'static str {
    match kind {
        InvokeKind::Drill => {
            "A drill is a rehearsal of the halt. It pauses nothing. It goes to every node, and each records that you ran it."
        }
        InvokeKind::Constitutional => {
            "A halt pauses every assistant on every node that receives it, at once; the nodes keep running. Unless a \
             majority of the holders confirms it, each node lifts it when its own fuse runs out (24 hours unless the \
             trust root names another)."
        }
        InvokeKind::Notify => "A notice goes to every node. It pauses nothing.",
    }
}

/// A draft kept until it is submitted.
struct Kept {
    kind: InvokeKind,
    /// The owner whose session drafted it.
    owner: String,
    holder: String,
    /// The holder's Ed25519 half and whole composite key, as the trust root
    /// seats them.
    ed25519: [u8; 32],
    composite: Vec<u8>,
    invocation_id: String,
    draft: Draft,
}

enum Slot {
    Ready(Box<Kept>),
    /// Taken by a submit that is in progress.
    Submitting,
    /// Put through the door once; never again.
    Used,
}

static DRAFTS: LazyLock<Mutex<HashMap<String, (Instant, Slot)>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

fn drafts() -> std::sync::MutexGuard<'static, HashMap<String, (Instant, Slot)>> {
    DRAFTS.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn keep(kept: Kept) -> Result<String, Refusal> {
    let mut raw = [0u8; 16];
    ciris_crypto::random::fill(&mut raw)
        .map_err(|_| refusal(StatusCode::SERVICE_UNAVAILABLE, "accord.device.no_randomness", "This device has no randomness to name the draft. Nothing was drafted."))?;
    let id = format!("ad-{}", hex::encode(raw));
    let now = Instant::now();
    let mut m = drafts();
    m.retain(|_, (exp, _)| *exp > now);
    if m.len() >= MAX_DRAFTS {
        if let Some(oldest) = m.iter().min_by_key(|(_, (e, _))| *e).map(|(k, _)| k.clone()) {
            m.remove(&oldest);
        }
    }
    let window = Duration::from_millis(crate::accord_invoke::PRESENT_WITHIN_MS);
    m.insert(id.clone(), (now + window, Slot::Ready(Box::new(kept))));
    Ok(id)
}

/// Take a draft for a submit: it is marked as in progress until
/// [`give_back`] or [`used`].
fn take(id: &str) -> Result<(Instant, Box<Kept>), Refusal> {
    let mut m = drafts();
    let unknown = || {
        refusal(
            StatusCode::NOT_FOUND,
            "accord.device.draft_unknown",
            "This node holds no such draft, or its window has passed. Draft the act again.",
        )
    };
    let Some((exp, slot)) = m.get_mut(id) else {
        return Err(unknown());
    };
    if *exp <= Instant::now() {
        m.remove(id);
        return Err(unknown());
    }
    let exp = *exp;
    match std::mem::replace(slot, Slot::Submitting) {
        Slot::Ready(k) => Ok((exp, k)),
        other => {
            *slot = other;
            Err(refusal(
                StatusCode::CONFLICT,
                "accord.device.already_submitted",
                "This draft was already submitted. A signed act is sent once; draft a new one to act again.",
            ))
        }
    }
}

/// Put a taken draft back (a submit refused before anything was sent).
fn give_back(id: &str, exp: Instant, kept: Box<Kept>) {
    drafts().insert(id.to_owned(), (exp, Slot::Ready(kept)));
}

/// Mark a taken draft as sent.
fn used(id: &str, exp: Instant) {
    drafts().insert(id.to_owned(), (exp, Slot::Used));
}

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0)
}

fn rfc3339_ms(ms: u64) -> Value {
    chrono::DateTime::from_timestamp_millis(i64::try_from(ms).unwrap_or(0))
        .map_or(Value::Null, |t| json!(t.to_rfc3339()))
}

/// The holder the trust root seats, named by its identity reference or by
/// its Ed25519 half (the key the app reads off the token's slot).
async fn seated_holder(
    engine: &Engine,
    holder: Option<&str>,
    ed25519: Option<&[u8; 32]>,
) -> Result<ciris_verify_core::edition2::genesis::PlacedHolder, Refusal> {
    let holders = engine.accord_holders().await.map_err(|e| {
        refusal(
            StatusCode::SERVICE_UNAVAILABLE,
            "accord.device.holders_not_judged",
            format!("The holders of the trust root could not be read here, so nothing was drafted: {e}"),
        )
    })?;
    holders
        .into_iter()
        .find(|h| holder.is_some_and(|r| r == h.identity_ref) || ed25519.is_some_and(|e| e == h.key.ed25519_half()))
        .ok_or_else(|| {
            refusal(
                StatusCode::FORBIDDEN,
                "accord.device.not_a_holder",
                "That key is not a holder the trust root seats on this node. Only a seated holder can run a drill or a halt.",
            )
        })
}

/// **Draft `kind` for a seated holder** and keep it for `owner`'s submit.
/// Answers the bytes the token signs and what the person must be shown.
///
/// # Errors
/// [`Refusal`]: the holder is not seated, the holders cannot be read, or the
/// draft cannot be made.
pub async fn draft(
    engine: &Engine,
    kind: InvokeKind,
    owner: &str,
    holder: Option<&str>,
    ed25519: Option<&[u8; 32]>,
) -> Result<Value, Refusal> {
    let h = seated_holder(engine, holder, ed25519).await?;
    let asserted_at_ms = now_ms();
    let d = crate::accord_invoke::draft_for_kid(kind, &h.kid, asserted_at_ms)
        .map_err(|e| refusal(StatusCode::BAD_GATEWAY, "accord.device.draft_failed", format!("The act could not be drafted: {e}")))?;
    let representative = ciris_crypto::composite::message_representative(&d.draft.sig_structure);
    let valid_until_ms = asserted_at_ms + crate::accord_invoke::PRESENT_WITHIN_MS;
    let name = act_name(kind);
    let ed_half: [u8; 32] = *h.key.ed25519_half();
    let answer_draft = d.draft.to_json();
    let draft_id = keep(Kept {
        kind,
        owner: owner.to_owned(),
        holder: d.holder.clone(),
        ed25519: ed_half,
        composite: h.key.as_bytes().to_vec(),
        invocation_id: d.invocation_id.clone(),
        draft: d.draft,
    })?;
    tracing::info!(holder = %d.holder, kind = name, draft = %draft_id, invocation = %d.invocation_id,
        "accord: an act was drafted for a holder's device");
    Ok(json!({
        "draft_id": draft_id,
        "kind": name,
        "holder": d.holder,
        "accord_root": crate::accord_halt_status::ACCORD_FAMILY_KEY_ID,
        "invocation_id": d.invocation_id,
        "asserted_at_ms": asserted_at_ms,
        "valid_until_ms": valid_until_ms,
        "sign": {
            // CC 2.6.1.7: the Ed25519 half signs M' as given (PureEdDSA),
            // the token's slot 9c, one tap.
            "message_representative_hex": hex::encode(representative),
            "algorithm": "Ed25519 (RFC 8032 PureEdDSA) over these exact bytes",
            "piv_slot": "9c",
            "ed25519_public_hex": hex::encode(ed_half),
        },
        // The wrapped layout is not served (see the module's note); a plain
        // seed needs no second signature.
        "wrap_challenge_hex": Value::Null,
        "second_half_layouts": ["seed"],
        "show": {
            "kind": name,
            "target": crate::accord_halt_status::ACCORD_FAMILY_KEY_ID,
            "holder": d.holder,
            "expires_at": rfc3339_ms(valid_until_ms),
            "effect": effect(kind),
        },
        "draft": answer_draft,
    }))
}

/// The holder's ML-DSA-65 half as a plain seed file's bytes: 32 raw bytes,
/// or the genesis layout's 64 hex characters (surrounding whitespace
/// allowed). Decoded straight into a zeroizing buffer; a refusal names
/// nothing of the file.
///
/// # Errors
/// `accord.device.second_half_unreadable`.
pub fn seed_from_file(file: &[u8]) -> Result<Zeroizing<[u8; 32]>, Refusal> {
    let unreadable = || {
        refusal(
            StatusCode::BAD_REQUEST,
            "accord.device.second_half_unreadable",
            "The second half of the key is not a seed file this node can read (32 bytes, or 64 hex characters). \
             Nothing was signed.",
        )
    };
    let mut seed = Zeroizing::new([0u8; 32]);
    let out: &mut [u8; 32] = &mut seed;
    if file.len() == 32 {
        out.copy_from_slice(file);
        return Ok(seed);
    }
    let text = std::str::from_utf8(file).map_err(|_| unreadable())?.trim();
    if text.len() != 64 {
        return Err(unreadable());
    }
    hex::decode_to_slice(text, out).map_err(|_| unreadable())?;
    Ok(seed)
}

/// The holder's second half, as the submit carries it.
pub enum SecondHalf {
    /// A plain ML-DSA-65 seed (the genesis layout).
    Seed(Zeroizing<[u8; 32]>),
    /// The USB-wrapped file (not served yet).
    Wrapped,
}

/// What a holder's device hands back.
pub struct Submission {
    pub draft_id: String,
    pub ed25519_public: [u8; 32],
    pub ed25519_signature: [u8; 64],
    pub second_half: SecondHalf,
}

/// **Submit a drafted act**: verify the device's Ed25519 signature, check
/// both halves are the seated holder's, sign the ML-DSA-65 half here, put the
/// assembled row through the accord door, and drop the second half. Answers
/// `(status, body)` as `POST /v1/accord/rows` does, with the act named.
///
/// # Errors
/// [`Refusal`], each by its own id; a refusal before the door leaves the
/// draft as it was, so the holder can try again.
pub async fn submit(engine: &Engine, kind: InvokeKind, owner: &str, sub: Submission) -> Result<(StatusCode, Value), Refusal> {
    let (exp, kept) = take(&sub.draft_id)?;
    match check_and_assemble(engine, kind, owner, &kept, &sub).await {
        Ok(statement) => {
            used(&sub.draft_id, exp);
            drop(sub);
            let name = act_name(kind);
            let answer = crate::accord_halt_status::put_row(engine, &statement).await;
            let status = answer.status();
            let bytes = axum::body::to_bytes(answer.into_body(), 1 << 20).await.unwrap_or_default();
            let mut v: Value = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
            if let Some(o) = v.as_object_mut() {
                o.insert("kind".into(), json!(name));
                o.insert("holder".into(), json!(kept.holder));
                o.insert("invocation_id".into(), json!(kept.invocation_id));
                o.insert("statement_hex".into(), json!(hex::encode(&statement)));
                if let Some(r) = ciris_persist::federation::edition2::names::RowId::of_statement(&statement) {
                    o.insert("row_id".into(), json!(r.hex()));
                }
            }
            tracing::warn!(holder = %kept.holder, kind = name, invocation = %kept.invocation_id, status = %status,
                "accord: a holder's act signed on their device was put through the door");
            Ok((status, v))
        }
        Err(r) => {
            drop(sub);
            give_back(&r.0, exp, kept);
            Err(r.1)
        }
    }
}

/// Every check before the door, then the assembled statement. The error
/// carries the draft id back so the caller can return the draft.
async fn check_and_assemble(
    engine: &Engine,
    kind: InvokeKind,
    owner: &str,
    kept: &Kept,
    sub: &Submission,
) -> Result<Vec<u8>, (String, Refusal)> {
    let fail = |r: Refusal| (sub.draft_id.clone(), r);
    // Another owner's draft reads as unknown: it names nothing to them.
    if kept.owner != owner {
        return Err(fail(refusal(
            StatusCode::NOT_FOUND,
            "accord.device.draft_unknown",
            "This node holds no such draft, or its window has passed. Draft the act again.",
        )));
    }
    if kept.kind != kind {
        return Err(fail(refusal(
            StatusCode::BAD_REQUEST,
            "accord.device.kind_mismatch",
            format!("This draft is a {}, not a {}. Submit it to its own route.", act_name(kept.kind), act_name(kind)),
        )));
    }
    if sub.ed25519_public != kept.ed25519 {
        return Err(fail(refusal(
            StatusCode::CONFLICT,
            "accord.device.wrong_slot_key",
            "The token's key is not the holder's the draft was made for. Use that holder's token.",
        )));
    }
    let representative = ciris_crypto::composite::message_representative(&kept.draft.sig_structure);
    let bad_signature = || {
        refusal(
            StatusCode::UNPROCESSABLE_ENTITY,
            "accord.device.bad_signature",
            "The token's signature does not verify over the bytes the draft asked it to sign. Nothing was sent.",
        )
    };
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&sub.ed25519_public).map_err(|_| fail(bad_signature()))?;
    vk.verify_strict(&representative, &ed25519_dalek::Signature::from_bytes(&sub.ed25519_signature))
        .map_err(|_| fail(bad_signature()))?;
    let seed = match &sub.second_half {
        SecondHalf::Seed(s) => s,
        SecondHalf::Wrapped => {
            return Err(fail(refusal(
                StatusCode::NOT_IMPLEMENTED,
                "accord.device.wrapped_not_served",
                "This node cannot open a wrapped second half without writing it to disk, which it never does. \
                 Use the plain seed on your stick.",
            )))
        }
    };
    // The ML-DSA-65 half signs here, once; the signer (and its expanded
    // key, zeroized on drop by ml-dsa) ends with this block.
    let signature = {
        let split = ciris_crypto::composite::SplitCompositeSigner::new(seed, &sub.ed25519_public)
            .map_err(|_| fail(bad_signature()))?;
        if split.public_key().as_bytes()[..] != kept.composite[..] {
            return Err(fail(refusal(
                StatusCode::CONFLICT,
                "accord.device.wrong_second_half",
                "The second half of the key is not the holder's the draft was made for. Use the stick that belongs \
                 with this token.",
            )));
        }
        split
            .assemble(&kept.draft.sig_structure, &sub.ed25519_signature)
            .map_err(|_| fail(bad_signature()))?
    };
    // The holder must still be seated when the row is sent.
    seated_holder(engine, Some(kept.holder.as_str()), None).await.map_err(fail)?;
    Ok(kept.draft.assemble(signature))
}

// ─── Routes ─────────────────────────────────────────────────────────────────

#[derive(Clone)]
struct St {
    engine: Arc<Engine>,
}

async fn owner_of_session(engine: &Engine, headers: &HeaderMap) -> Result<String, Refusal> {
    use crate::drive_auth::OwnerRefusal;
    match crate::drive_auth::owner_session(engine, headers).await {
        Ok(o) => Ok(o.key_id),
        Err(OwnerRefusal::Delegated) => Err(refusal(
            StatusCode::FORBIDDEN,
            "accord.device.delegate_may_not_act",
            "A delegated session cannot act for a holder. Sign in as yourself.",
        )),
        Err(OwnerRefusal::NoOwnerSession) => Err(refusal(
            StatusCode::UNAUTHORIZED,
            "accord.device.owner_session_required",
            "A holder acts from their own device, signed in as its owner.",
        )),
    }
}

fn bad_request(detail: &'static str) -> Refusal {
    refusal(StatusCode::BAD_REQUEST, "accord.device.bad_request", detail)
}

fn hex32(s: &str) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    hex::decode_to_slice(s.trim(), &mut out).ok().map(|()| out)
}

fn hex64(s: &str) -> Option<[u8; 64]> {
    let mut out = [0u8; 64];
    hex::decode_to_slice(s.trim(), &mut out).ok().map(|()| out)
}

#[derive(Deserialize)]
struct DraftBody {
    #[serde(default)]
    holder: Option<String>,
    #[serde(default)]
    ed25519_public_hex: Option<String>,
}

/// The submit's body. The second half's fields are scrubbed when it drops.
#[derive(Deserialize)]
struct SubmitBody {
    draft_id: String,
    ed25519_public_hex: String,
    ed25519_signature_hex: String,
    /// The plain seed file's bytes, base64.
    #[serde(default)]
    mldsa_seed_file_base64: Option<String>,
    /// The wrapped file's bytes, base64 (not served yet).
    #[serde(default)]
    mldsa_wrapped_file_base64: Option<String>,
    /// The token's signature over the wrap challenge (as secret as the seed).
    #[serde(default)]
    wrap_challenge_signature_hex: Option<String>,
}

impl Drop for SubmitBody {
    fn drop(&mut self) {
        self.mldsa_seed_file_base64.zeroize();
        self.mldsa_wrapped_file_base64.zeroize();
        self.wrap_challenge_signature_hex.zeroize();
    }
}

async fn draft_route(kind: InvokeKind, st: St, headers: HeaderMap, body: axum::body::Bytes) -> Response {
    let owner = match owner_of_session(&st.engine, &headers).await {
        Ok(o) => o,
        Err(r) => return r.into_response(),
    };
    let Ok(b) = serde_json::from_slice::<DraftBody>(&body) else {
        return bad_request("The body is {holder} (an identity reference) or {ed25519_public_hex} (the token's key).")
            .into_response();
    };
    let holder = b.holder.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let ed = match b.ed25519_public_hex.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(h) => match hex32(h) {
            Some(k) => Some(k),
            None => return bad_request("ed25519_public_hex: 32 bytes of hex.").into_response(),
        },
        None => None,
    };
    if holder.is_none() == ed.is_none() {
        return bad_request("Name the holder by exactly one of holder or ed25519_public_hex.").into_response();
    }
    match draft(&st.engine, kind, &owner, holder, ed.as_ref()).await {
        Ok(v) => Json(v).into_response(),
        Err(r) => r.into_response(),
    }
}

async fn submit_route(kind: InvokeKind, st: St, headers: HeaderMap, body: axum::body::Bytes) -> Response {
    let owner = match owner_of_session(&st.engine, &headers).await {
        Ok(o) => o,
        Err(r) => return r.into_response(),
    };
    // Parse from a copy this module scrubs; a parse error is never quoted
    // (serde's message can carry the value it read).
    let mut raw: Vec<u8> = body.into();
    let parsed = serde_json::from_slice::<SubmitBody>(&raw);
    raw.zeroize();
    let Ok(b) = parsed else {
        return bad_request(
            "The body is {draft_id, ed25519_public_hex, ed25519_signature_hex, mldsa_seed_file_base64}.",
        )
        .into_response();
    };
    let (Some(ed25519_public), Some(ed25519_signature)) = (hex32(&b.ed25519_public_hex), hex64(&b.ed25519_signature_hex))
    else {
        return bad_request("ed25519_public_hex is 32 bytes of hex and ed25519_signature_hex 64.").into_response();
    };
    let second_half = match (b.mldsa_seed_file_base64.as_deref(), b.mldsa_wrapped_file_base64.as_deref()) {
        (Some(seed), None) => {
            let file = match base64::engine::general_purpose::STANDARD.decode(seed.trim()) {
                Ok(f) => Zeroizing::new(f),
                Err(_) => {
                    return refusal(
                        StatusCode::BAD_REQUEST,
                        "accord.device.second_half_unreadable",
                        "mldsa_seed_file_base64 is not base64. Nothing was signed.",
                    )
                    .into_response()
                }
            };
            match seed_from_file(&file) {
                Ok(s) => SecondHalf::Seed(s),
                Err(r) => return r.into_response(),
            }
        }
        (None, Some(_)) => SecondHalf::Wrapped,
        _ => {
            return bad_request("Send the second half of the key once: mldsa_seed_file_base64 (or, when served, the wrapped file).")
                .into_response()
        }
    };
    let sub = Submission { draft_id: b.draft_id.trim().to_owned(), ed25519_public, ed25519_signature, second_half };
    drop(b);
    match submit(&st.engine, kind, &owner, sub).await {
        Ok((status, v)) => (status, Json(v)).into_response(),
        Err(r) => r.into_response(),
    }
}

async fn drill_draft(State(st): State<St>, headers: HeaderMap, body: axum::body::Bytes) -> Response {
    draft_route(InvokeKind::Drill, st, headers, body).await
}
async fn halt_draft(State(st): State<St>, headers: HeaderMap, body: axum::body::Bytes) -> Response {
    draft_route(InvokeKind::Constitutional, st, headers, body).await
}
async fn drill_submit(State(st): State<St>, headers: HeaderMap, body: axum::body::Bytes) -> Response {
    submit_route(InvokeKind::Drill, st, headers, body).await
}
async fn halt_submit(State(st): State<St>, headers: HeaderMap, body: axum::body::Bytes) -> Response {
    submit_route(InvokeKind::Constitutional, st, headers, body).await
}

/// The four routes, each over the owner's session (checked in the handler).
pub fn router(engine: Arc<Engine>) -> Router {
    Router::new()
        .route("/v1/accord/drill/draft", axum::routing::post(drill_draft))
        .route("/v1/accord/drill/submit", axum::routing::post(drill_submit))
        .route("/v1/accord/halt/draft", axum::routing::post(halt_draft))
        .route("/v1/accord/halt/submit", axum::routing::post(halt_submit))
        .with_state(St { engine })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_seed_file_reads_as_hex_text_or_raw_bytes_and_a_bad_one_names_nothing() {
        let hex_file = format!("{}\n", "0a".repeat(32));
        assert_eq!(*seed_from_file(hex_file.as_bytes()).unwrap(), [0x0a; 32]);
        assert_eq!(*seed_from_file(&[7u8; 32]).unwrap(), [7; 32]);
        let bad = format!("{}zz", "0a".repeat(31));
        let r = seed_from_file(bad.as_bytes()).unwrap_err();
        assert_eq!(r.reason_id, "accord.device.second_half_unreadable");
        assert!(!r.detail.contains("0a") && !r.detail.contains("zz"), "the refusal quotes nothing of the file: {}", r.detail);
        assert!(seed_from_file(b"short").is_err());
    }

    #[test]
    fn a_draft_is_taken_once_and_a_second_take_is_already_submitted() {
        let kept = Kept {
            kind: InvokeKind::Drill,
            owner: "alice".into(),
            holder: "h".into(),
            ed25519: [0; 32],
            composite: Vec::new(),
            invocation_id: "inv-x".into(),
            draft: Draft { protected: Vec::new(), payload: Vec::new(), sig_structure: Vec::new() },
        };
        let id = keep(kept).unwrap();
        let (exp, k) = take(&id).expect("taken");
        assert_eq!(take(&id).unwrap_err().reason_id, "accord.device.already_submitted", "in progress");
        give_back(&id, exp, k);
        let (exp, _k) = take(&id).expect("taken again after it was given back");
        used(&id, exp);
        assert_eq!(take(&id).unwrap_err().reason_id, "accord.device.already_submitted");
        assert_eq!(take("ad-none").unwrap_err().reason_id, "accord.device.draft_unknown");
    }

    #[test]
    fn the_submit_body_scrubs_its_second_half_on_drop() {
        // The Drop impl runs; this asserts the fields it names exist and are
        // the secret ones (a rename would stop compiling here).
        let b: SubmitBody = serde_json::from_value(json!({
            "draft_id": "ad-1", "ed25519_public_hex": "", "ed25519_signature_hex": "",
            "mldsa_seed_file_base64": "c2VlZA==",
        }))
        .unwrap();
        assert!(b.mldsa_seed_file_base64.is_some());
        drop(b);
    }
}
