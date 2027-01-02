//! **A drill or a halt signed from a holder's own device** (0.7.7;
//! CIRISServer#1049, part of #1045).
//!
//! `POST /v1/accord/drill` and `/halt` open the holder's token on the node
//! itself through PKCS#11, which a phone's embedded node cannot do. These
//! routes split the act in two, over the owner's session (the holder signs in
//! on their own device as its owner), not loopback only (a secret second half excepted, below):
//!
//! 1. **Draft** (`POST /v1/accord/{drill,halt}/draft {holder | ed25519_public_hex}`):
//!    the node drafts the invocation with persist (`halt::invocation_draft`,
//!    through [`crate::accord_invoke::draft_for_kid`]) for a holder the trust
//!    root seats, and answers the exact bytes the token signs: the message
//!    representative `M'` of the draft (CC 2.6.1.7), with what the person must
//!    be shown (kind, target, expiry). The draft is kept here, under a
//!    `draft_id`, until it is submitted or its window ends.
//! 2. **Submit** (`POST /v1/accord/{drill,halt}/submit`), in one of two forms:
//!    - **two signatures**, from any connection over the owner's session: the
//!      Ed25519 signature the token made over `M'`, the slot's public key, and
//!      the ML-DSA-65 half's signature made on the device over the same `M'`
//!      under the composite's label as its FIPS 204 context. Nothing secret
//!      is sent. The node assembles with Verify's `assemble_composite`, which
//!      checks both halves under the holder's composite key as the trust root
//!      seats it (taken at draft time, never from the request);
//!    - **the seed**, on this device only (a loopback peer and no proxy
//!      between, [`crate::caller_address::is_own_device`]): the holder's plain
//!      ML-DSA-65 seed file for this one call; the node signs that half
//!      (`ciris_crypto::composite::SplitCompositeSigner`) and drops it.
//!
//!    Either way the node checks the Ed25519 signature under the slot key and
//!    the slot key against the seated holder, and puts the row through the
//!    accord door ([`crate::accord_halt_status::put_row`]).
//!
//! **The answer to a halt** (`/v1/accord/halt/confirm/…` and `/v1/accord/halt/resume/…`) goes
//! the same two ways; what is drafted is [`crate::accord_lifecycle`]'s.
//!
//! Rulings that bind it (owner, 2026-12-20): the second half stays on the
//! holder's USB key; the node assembles; the app holds no key and has no
//! ML-DSA code. **A seed is a secret that does not end with the call**:
//! whatever sees the request or the node's memory holds that holder's
//! post-quantum half for good, and a seat requires `pq_custody:
//! removable_offline` (CC 4.2.3). So a submit that carries a secret second
//! half from anywhere but this device is refused
//! (`accord.device.second_half_loopback_only`) before the secret is parsed
//! or copied: the route reads the public fields first, with the secret
//! fields skipped in place. A reverse proxy in front of the node adds a
//! forwarding header, which makes the request not this device's; a proxy
//! that adds none would read as local (the existing rule's limit), so a
//! secret second half is also taken only where the node is a person's own
//! install, a phone or a desktop
//! ([`crate::host_kind::is_personal_install`]): never on a hosted node, a
//! container or a managed agent's node.
//!
//! **Where a seed is taken, it is used for this one call.** It is decoded
//! into a zeroizing buffer, signs once and is dropped. It is never written to
//! disk, never logged and never named in an answer: every refusal on its path
//! is a fixed sentence (a decoder's own error can quote the bytes it choked
//! on, so none is passed on), and the node's error-body log
//! (`crate::http_log`) therefore records nothing of it. The request body is
//! parsed from a copy this module scrubs; the buffer the HTTP stack read it
//! into is freed by that stack, unscrubbed.
//!
//! **The wrapped layout is not served yet.** A holder whose second half is
//! the USB-wrapped file (`ciris-keyring` `usb_wrapped_mldsa65`) needs the
//! keyring to open that file from bytes with a wrap-challenge signature made
//! elsewhere; the pinned keyring (v25.2.0) opens it only from a directory and
//! with a signer it calls itself, and keeps the wrap challenge private.
//! Writing the file to disk to open it would break the ruling above, so such
//! a submit is refused by name (`accord.device.wrapped_not_served`). This
//! blocks no real holder: the genesis holders' sticks hold plain seeds.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use base64::Engine as _;
use ciris_persist::federation::edition2::emit::Draft;
use ciris_persist::federation::edition2::halt::{InvokeKind, LifecycleKind};
use ciris_persist::prelude::Engine;
use serde::Deserialize;
use serde_json::{json, Value};
use zeroize::{Zeroize, Zeroizing};

use crate::accord_lifecycle::Act;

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

pub(crate) fn refusal(status: StatusCode, reason_id: &'static str, detail: impl Into<String>) -> Refusal {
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

/// What the person is told the act does, before the token is tapped.
fn effect(act: Act) -> &'static str {
    match act {
        Act::Invoke(InvokeKind::Drill) => {
            "A drill is a rehearsal of the halt. It pauses nothing. It goes to every node, and each records that you ran it."
        }
        Act::Invoke(InvokeKind::Constitutional) => {
            "A halt pauses every assistant on every node that receives it, at once; the nodes keep running. Unless a \
             majority of the holders confirms it, each node lifts it when its own fuse runs out (24 hours unless the \
             trust root names another)."
        }
        Act::Invoke(InvokeKind::Notify) => "A notice goes to every node. It pauses nothing.",
        Act::Answer(LifecycleKind::Confirmed) => {
            "This keeps the halt in force until a majority of the holders ends it. It counts once a majority has signed it, \
             and only before the halt runs out."
        }
        Act::Answer(LifecycleKind::Active) => {
            "This lets every assistant go on, once a majority of the holders has signed it. It ends this one halt and no other."
        }
    }
}

/// A draft kept until it is submitted.
struct Kept {
    act: Act,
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
        .map_err(|_| refusal(StatusCode::SERVICE_UNAVAILABLE, "accord.device.no_randomness", "This device couldn't prepare that. Nothing was sent. Try again."))?;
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
            "That draft is gone or too old. Start again.",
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
                "This was already sent. Start a new one to do it again.",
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
                "That key isn't one of the accord's holder keys, so it can't run a drill or a halt.",
            )
        })
}

/// **Draft `act` for a seated holder** and keep it for `owner`'s submit.
/// Answers the bytes the token signs and what the person must be shown.
///
/// # Errors
/// [`Refusal`]: the holder is not seated, the holders cannot be read, the
/// draft cannot be made, or (an answer to a halt) what
/// [`crate::accord_lifecycle::open`] refuses.
pub async fn draft(
    engine: &Engine,
    act: impl Into<Act>,
    owner: &str,
    holder: Option<&str>,
    ed25519: Option<&[u8; 32]>,
) -> Result<Value, Refusal> {
    let h = seated_holder(engine, holder, ed25519).await?;
    let act = act.into();
    let now = now_ms();
    let (d, asserted_at_ms, valid_until_ms, counted) = match act {
        Act::Invoke(kind) => {
            let d = crate::accord_invoke::draft_for_kid(kind, &h.identity_ref, &h.kid, now)
                .map_err(|e| refusal(StatusCode::BAD_GATEWAY, "accord.device.draft_failed", format!("The act could not be drafted: {e}")))?;
            (d, now, now + crate::accord_invoke::PRESENT_WITHIN_MS, None)
        }
        Act::Answer(kind) => {
            let a = crate::accord_lifecycle::open(engine, kind).await?.draft_for(&h.kid, now)?;
            let counted = json!({
                "names_halt": a.halt.hex(),
                "voices_held": a.voices_held,
                "voices_needed": a.voices_needed,
                // What this holder's signature adds to.
                "opens_the_row": a.voices_held.is_empty(),
            });
            (a.drafted, a.asserted_at_ms, a.valid_until_ms, Some(counted))
        }
    };
    let representative = ciris_crypto::composite::message_representative(&d.draft.sig_structure);
    let name = act.name();
    let ed_half: [u8; 32] = *h.key.ed25519_half();
    let answer_draft = d.draft.to_json();
    let draft_id = keep(Kept {
        act,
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
        // CC 2.6.1.7, Verify's contract (`ciris-crypto` composite.rs):
        // both halves sign the SAME 127 bytes, the message representative of
        // the draft's `sig_structure`; the node assembles over the
        // `sig_structure` itself (`assemble_composite` recomputes the
        // representative). Said in words too, so the device cannot get it wrong.
        "sign": {
            "message_representative_hex": hex::encode(representative),
            "algorithm": "Ed25519 (RFC 8032 PureEdDSA) over these exact bytes",
            "piv_slot": "9c",
            "ed25519_public_hex": hex::encode(ed_half),
        },
        "sign_mldsa65": {
            "message_representative_hex": hex::encode(representative),
            "fips204_context_hex": hex::encode(ciris_crypto::composite::LABEL),
            "fips204_context_text": std::str::from_utf8(ciris_crypto::composite::LABEL).unwrap_or_default(),
            "signature_len": ciris_crypto::composite::MLDSA65_SIG_LEN,
        },
        "what_each_half_signs":
            "Both halves sign the same 127 bytes, message_representative_hex: \
             \"CompositeAlgorithmSignatures2025\" (32 bytes), then \"COMPSIG-MLDSA65-Ed25519-SHA512\" (30 bytes), \
             then 0x00, then SHA-512 of draft.sig_structure (64 bytes). Never sign draft.sig_structure itself. \
             The Ed25519 half is PureEdDSA over those 127 bytes, no prehash, 64 bytes. The ML-DSA-65 half is \
             FIPS 204 signing over those 127 bytes with the context string set to the 30-byte label \
             COMPSIG-MLDSA65-Ed25519-SHA512 (fips204_context_hex), 3309 bytes; an empty context is refused. \
             The node assembles the two over draft.sig_structure.",
        // What a submit may carry (#1049; the owner decides the final shape).
        "submit_forms": [
            {
                "form": "two_signatures",
                "fields": ["draft_id", "ed25519_public_hex", "ed25519_signature_hex", "mldsa_signature_hex"],
                "from": "any connection, over the owner's session",
            },
            {
                "form": "seed",
                "fields": ["draft_id", "ed25519_public_hex", "ed25519_signature_hex", "mldsa_seed_file_base64"],
                "from": "this device only (loopback, no proxy between)",
            },
        ],
        // The wrapped layout is not served (see the module's note).
        "wrap_challenge_hex": Value::Null,
        "show": {
            "kind": name,
            "target": crate::accord_halt_status::ACCORD_FAMILY_KEY_ID,
            "holder": d.holder,
            "expires_at": rfc3339_ms(valid_until_ms),
            "effect": effect(act),
            // An answer to a halt: which halt, and how many holders have signed this row.
            "counted": counted,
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
            "The key file on the USB stick couldn't be read. Nothing was signed.",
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
    /// The ML-DSA-65 half's signature, made on the device over the same
    /// message representative under the composite's label as its FIPS 204
    /// context. Carries no secret; taken over any connection.
    Signature(Vec<u8>),
    /// A plain ML-DSA-65 seed (the genesis layout). Taken on this device only.
    Seed(Zeroizing<[u8; 32]>),
    /// The USB-wrapped file (not served yet). Taken on this device only.
    Wrapped,
}

/// What a holder's device hands back.
pub struct Submission {
    pub draft_id: String,
    pub ed25519_public: [u8; 32],
    pub ed25519_signature: [u8; 64],
    pub second_half: SecondHalf,
    /// The request came straight from this device: a loopback peer and no
    /// proxy between ([`crate::caller_address::is_own_device`]), on a node
    /// that is a person's own install
    /// ([`crate::host_kind::is_personal_install`]). A second half that is a
    /// secret is taken only then.
    pub from_own_device: bool,
}

/// The refusal of a secret second half sent from anywhere but this device.
fn second_half_loopback_only() -> Refusal {
    refusal(
        StatusCode::FORBIDDEN,
        "accord.device.second_half_loopback_only",
        "Do this on the device the USB stick is plugged into. Nothing was signed.",
    )
}

/// **Submit a drafted act**: verify the device's Ed25519 signature, check
/// both halves are the seated holder's, sign the ML-DSA-65 half here, put the
/// assembled row through the accord door, and drop the second half. Answers
/// `(status, body)` as `POST /v1/accord/rows` does, with the act named.
///
/// # Errors
/// [`Refusal`], each by its own id; a refusal before the door leaves the
/// draft as it was, so the holder can try again.
pub async fn submit(engine: &Engine, act: impl Into<Act>, owner: &str, sub: Submission) -> Result<(StatusCode, Value), Refusal> {
    let act = act.into();
    let (exp, kept) = take(&sub.draft_id)?;
    match check_and_assemble(engine, act, owner, &kept, &sub).await {
        Ok(statement) => {
            used(&sub.draft_id, exp);
            drop(sub);
            let name = act.name();
            let answer = crate::accord_halt_status::put_row(engine, &statement).await;
            let status = answer.status();
            if status.is_success() {
                crate::accord_waiting::holds(owner, &kept.holder);
            }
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
    act: Act,
    owner: &str,
    kept: &Kept,
    sub: &Submission,
) -> Result<Vec<u8>, (String, Refusal)> {
    let fail = |r: Refusal| (sub.draft_id.clone(), r);
    // A secret second half is never used off this device (CC 4.2.3: a
    // holder's post-quantum half is `removable_offline`; no person's key is
    // on a node beyond the node's own). The route refuses it before parsing;
    // this is the same rule for every other caller of `submit`.
    if matches!(sub.second_half, SecondHalf::Seed(_) | SecondHalf::Wrapped) && !sub.from_own_device {
        return Err(fail(second_half_loopback_only()));
    }
    // Another owner's draft reads as unknown: it names nothing to them.
    if kept.owner != owner {
        return Err(fail(refusal(
            StatusCode::NOT_FOUND,
            "accord.device.draft_unknown",
            "That draft is gone or too old. Start again.",
        )));
    }
    if kept.act != act {
        return Err(fail(refusal(
            StatusCode::BAD_REQUEST,
            "accord.device.kind_mismatch",
            format!("This draft is for {}, not for {}. Submit it to its own route.", kept.act.name(), act.name()),
        )));
    }
    if sub.ed25519_public != kept.ed25519 {
        return Err(fail(refusal(
            StatusCode::CONFLICT,
            "accord.device.wrong_slot_key",
            "That isn't the security key this was made for. Use that holder's key.",
        )));
    }
    let representative = ciris_crypto::composite::message_representative(&kept.draft.sig_structure);
    let bad_signature = || {
        refusal(
            StatusCode::UNPROCESSABLE_ENTITY,
            "accord.device.bad_signature",
            "The security key's signature doesn't match. Nothing was sent. Try again.",
        )
    };
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&sub.ed25519_public).map_err(|_| fail(bad_signature()))?;
    vk.verify_strict(&representative, &ed25519_dalek::Signature::from_bytes(&sub.ed25519_signature))
        .map_err(|_| fail(bad_signature()))?;
    let seed = match &sub.second_half {
        SecondHalf::Seed(s) => s,
        SecondHalf::Signature(ml) => {
            // Both halves were signed on the device. Verify's assembler checks
            // each under the holder's composite key as the trust root seats it
            // (kept at draft time, never taken from the request): a half by
            // another key, over another representative or under another
            // context is refused (`assemble_composite`, CC 2.6.1.7).
            if ml.len() != ciris_crypto::composite::MLDSA65_SIG_LEN {
                return Err(fail(refusal(
                    StatusCode::BAD_REQUEST,
                    "accord.device.mldsa_signature_malformed",
                    format!(
                        "The ML-DSA-65 signature is {} bytes, not {}. Nothing was sent.",
                        ml.len(),
                        ciris_crypto::composite::MLDSA65_SIG_LEN
                    ),
                )));
            }
            let public = ciris_crypto::composite::CompositePublicKey::from_bytes(&kept.composite).map_err(|_| {
                fail(refusal(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "accord.device.holders_not_judged",
                    "This device couldn't check who the holders are right now. Nothing was sent. Try again shortly.",
                ))
            })?;
            let signature =
                ciris_crypto::composite::assemble_composite(&public, &kept.draft.sig_structure, ml, &sub.ed25519_signature)
                    .map_err(|_| {
                        fail(refusal(
                            StatusCode::UNPROCESSABLE_ENTITY,
                            "accord.device.bad_mldsa_signature",
                            "The second signature doesn't match. Nothing was sent. Try again.",
                        ))
                    })?;
            seated_holder(engine, Some(kept.holder.as_str()), None).await.map_err(fail)?;
            return Ok(kept.draft.assemble(signature));
        }
        SecondHalf::Wrapped => {
            return Err(fail(refusal(
                StatusCode::NOT_IMPLEMENTED,
                "accord.device.wrapped_not_served",
                "The key file on this stick is locked, and this device can't open it safely. Nothing was signed.",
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
                "That isn't the USB stick that belongs with this security key. Use the matching one.",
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
    /// This node is a person's own install (a phone, a desktop), read once
    /// when the routes are mounted. A secret second half is taken only there.
    personal_install: bool,
}

async fn owner_of_session(engine: &Engine, headers: &HeaderMap) -> Result<String, Refusal> {
    use crate::drive_auth::OwnerRefusal;
    match crate::drive_auth::owner_session(engine, headers).await {
        Ok(o) => Ok(o.key_id),
        Err(OwnerRefusal::Delegated) => Err(refusal(
            StatusCode::FORBIDDEN,
            "accord.device.delegate_may_not_act",
            "This sign-in acts for the owner, and that doesn't include acting as an accord holder. Sign in as yourself.",
        )),
        Err(OwnerRefusal::NoOwnerSession) => Err(refusal(
            StatusCode::UNAUTHORIZED,
            "accord.device.owner_session_required",
            "Sign in as this device's owner first.",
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

async fn draft_route(act: impl Into<Act>, st: St, headers: HeaderMap, body: axum::body::Bytes) -> Response {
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
    match draft(&st.engine, act, &owner, holder, ed.as_ref()).await {
        Ok(v) => Json(v).into_response(),
        Err(r) => r.into_response(),
    }
}

/// The submit's public fields, and whether a secret was sent, read without
/// copying the secret (`IgnoredAny` skips a value in place).
#[derive(Deserialize)]
struct SubmitShape {
    draft_id: String,
    ed25519_public_hex: String,
    ed25519_signature_hex: String,
    #[serde(default)]
    mldsa_signature_hex: Option<String>,
    #[serde(default)]
    mldsa_seed_file_base64: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    mldsa_wrapped_file_base64: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    wrap_challenge_signature_hex: Option<serde::de::IgnoredAny>,
}

/// A submit body is small: two signatures in hex, or a seed file.
const SUBMIT_BODY_LIMIT: usize = 64 * 1024;

async fn submit_route(act: impl Into<Act>, st: St, req: axum::extract::Request) -> Response {
    let (parts, body) = req.into_parts();
    let owner = match owner_of_session(&st.engine, &parts.headers).await {
        Ok(o) => o,
        Err(r) => return r.into_response(),
    };
    // The existing rule for "this device itself": a loopback peer (an
    // IPv4-mapped one included) and no forwarding header, so a proxy in
    // front of the node never reads as local (`crate::caller_address`).
    let peer = parts.extensions.get::<axum::extract::ConnectInfo<std::net::SocketAddr>>().map(|c| c.0.ip());
    // And only on a person's own install (a phone, a desktop): on a hosted
    // node a proxy on the same host that adds no forwarding header would read
    // as loopback, and a hosted node is nobody's own device.
    let own_device = st.personal_install && crate::caller_address::is_own_device(&parts.headers, peer);
    let Ok(body) = axum::body::to_bytes(body, SUBMIT_BODY_LIMIT).await else {
        return bad_request("The body could not be read (at most 64 KiB).").into_response();
    };
    // Parse from a copy this module scrubs; a parse error is never quoted
    // (serde's message can carry the value it read).
    let mut raw: Vec<u8> = body.into();
    let Ok(shape) = serde_json::from_slice::<SubmitShape>(&raw) else {
        raw.zeroize();
        return bad_request(
            "The body is {draft_id, ed25519_public_hex, ed25519_signature_hex, mldsa_signature_hex}.",
        )
        .into_response();
    };
    let secret = shape.mldsa_seed_file_base64.is_some()
        || shape.mldsa_wrapped_file_base64.is_some()
        || shape.wrap_challenge_signature_hex.is_some();
    // A secret second half from off this device is refused before it is
    // parsed or copied anywhere.
    if secret && !own_device {
        raw.zeroize();
        return second_half_loopback_only().into_response();
    }
    let (Some(ed25519_public), Some(ed25519_signature)) =
        (hex32(&shape.ed25519_public_hex), hex64(&shape.ed25519_signature_hex))
    else {
        raw.zeroize();
        return bad_request("ed25519_public_hex is 32 bytes of hex and ed25519_signature_hex 64.").into_response();
    };
    let second_half = match (secret, shape.mldsa_signature_hex.as_deref()) {
        (true, Some(_)) => {
            raw.zeroize();
            return bad_request("Send the second half once: two signatures, or (on this device) the seed file.")
                .into_response();
        }
        (false, Some(h)) => {
            raw.zeroize();
            match hex::decode(h.trim()) {
                Ok(sig) => SecondHalf::Signature(sig),
                Err(_) => return bad_request("mldsa_signature_hex is not hex.").into_response(),
            }
        }
        (false, None) => {
            raw.zeroize();
            return bad_request("Send the ML-DSA-65 signature (mldsa_signature_hex), or on this device the seed file.")
                .into_response();
        }
        (true, None) => {
            let parsed = serde_json::from_slice::<SubmitBody>(&raw);
            raw.zeroize();
            let Ok(b) = parsed else {
                return bad_request("The second half could not be read. Nothing was signed.").into_response();
            };
            let half = match (b.mldsa_seed_file_base64.as_deref(), b.mldsa_wrapped_file_base64.as_deref()) {
                (Some(seed), None) => {
                    let file = match base64::engine::general_purpose::STANDARD.decode(seed.trim()) {
                        Ok(f) => Zeroizing::new(f),
                        Err(_) => {
                            return refusal(
                                StatusCode::BAD_REQUEST,
                                "accord.device.second_half_unreadable",
                                "The key file on the USB stick couldn't be read. Nothing was signed.",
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
                    return bad_request("Send the second half of the key once.").into_response();
                }
            };
            drop(b);
            half
        }
    };
    let sub = Submission {
        draft_id: shape.draft_id.trim().to_owned(),
        ed25519_public,
        ed25519_signature,
        second_half,
        from_own_device: own_device,
    };
    match submit(&st.engine, act, &owner, sub).await {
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
async fn drill_submit(State(st): State<St>, req: axum::extract::Request) -> Response {
    submit_route(InvokeKind::Drill, st, req).await
}
async fn halt_submit(State(st): State<St>, req: axum::extract::Request) -> Response {
    submit_route(InvokeKind::Constitutional, st, req).await
}
async fn confirm_draft(State(st): State<St>, headers: HeaderMap, body: axum::body::Bytes) -> Response {
    draft_route(LifecycleKind::Confirmed, st, headers, body).await
}
async fn confirm_submit(State(st): State<St>, req: axum::extract::Request) -> Response {
    submit_route(LifecycleKind::Confirmed, st, req).await
}
async fn resume_draft(State(st): State<St>, headers: HeaderMap, body: axum::body::Bytes) -> Response {
    draft_route(LifecycleKind::Active, st, headers, body).await
}
async fn resume_submit(State(st): State<St>, req: axum::extract::Request) -> Response {
    submit_route(LifecycleKind::Active, st, req).await
}

/// The eight routes, each over the owner's session (checked in the handler).
pub fn router(engine: Arc<Engine>) -> Router {
    router_on(engine, crate::host_kind::is_personal_install())
}

/// [`router`], with the reading of whether this node is a person's own
/// install given by the caller (tests name both cases on any machine).
pub fn router_on(engine: Arc<Engine>, personal_install: bool) -> Router {
    Router::new()
        .route("/v1/accord/drill/draft", axum::routing::post(drill_draft))
        .route("/v1/accord/drill/submit", axum::routing::post(drill_submit))
        .route("/v1/accord/halt/draft", axum::routing::post(halt_draft))
        .route("/v1/accord/halt/submit", axum::routing::post(halt_submit))
        .route("/v1/accord/halt/confirm/draft", axum::routing::post(confirm_draft))
        .route("/v1/accord/halt/confirm/submit", axum::routing::post(confirm_submit))
        .route("/v1/accord/halt/resume/draft", axum::routing::post(resume_draft))
        .route("/v1/accord/halt/resume/submit", axum::routing::post(resume_submit))
        .with_state(St { engine, personal_install })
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
            act: InvokeKind::Drill.into(),
            owner: "alice".into(),
            holder: "h".into(),
            ed25519: [0; 32],
            composite: Vec::new(),
            invocation_id: "inv-x".into(),
            draft: Draft { protected: Vec::new(), payload: Vec::new(), sig_structure: Vec::new() },
        };
        let id = keep(kept).unwrap();
        let (exp, k) = take(&id).expect("taken");
        assert_eq!(take(&id).err().expect("refused").reason_id, "accord.device.already_submitted", "in progress");
        give_back(&id, exp, k);
        let (exp, _k) = take(&id).expect("taken again after it was given back");
        used(&id, exp);
        assert_eq!(take(&id).err().expect("refused").reason_id, "accord.device.already_submitted");
        assert_eq!(take("ad-none").err().expect("refused").reason_id, "accord.device.draft_unknown");
    }

    /// The drill and halt device words are not named in `features` until
    /// the owner decides the shape of the submit (#1049: the seed form is
    /// loopback only, the two-signature form is new). Naming them is that
    /// decision; this test is to be changed with it, not around it.
    #[test]
    fn the_device_words_are_not_named_until_the_owner_decides_the_shape() {
        let conformance = include_str!("conformance.rs");
        for word in ["accord_device::FEATURE_DRILL", "accord_device::FEATURE_HALT", FEATURE_DRILL, FEATURE_HALT] {
            assert!(!conformance.contains(word), "{word} is named in features before the owner decided the shape");
        }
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
