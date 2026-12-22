//! **A holder invokes from the node their hardware is on** (0.6; Eric
//! 12-04: halt from the app exists on 0.6).
//!
//! `POST /v1/accord/halt` and `POST /v1/accord/drill`, loopback only. The node
//! opens the holder's YubiKey (Ed25519) and ML-DSA-65 key exactly as
//! `ciris-server accord sign-bytes` does, drafts the invocation with persist
//! ([`halt::invocation_draft`]), has the holder's composite key sign the
//! draft, and puts the statement through the door every accord row takes
//! ([`crate::accord_halt_status::put_row`]). The authority is the holder's
//! signature: a key that is not a holder in force produces a well-formed
//! statement the door refuses by name. A constitutional halt latches on ONE
//! holder's statement.
//!
//! Body: `{key_id, usb | mldsa_seed, identity_ref?, pkcs11?: {user_pin?,
//! piv_slot?, module_path?}}`. `key_id` is the holder's label (`A1`); `usb`
//! the directory of a USB-wrapped ML-DSA key, `mldsa_seed` the 11-21 genesis
//! layout's hex seed file; `identity_ref`, when sent, must be the key the
//! token turns out to be. The PIN is used for this one signature and dropped.
//!
//! 200: what `POST /v1/accord/rows` answers for an invocation, plus
//! `invocation_id`, `holder`, `kind` and `statement_hex` (the signed row, to
//! hand to other nodes' `/v1/accord/rows`). Refusals carry `reason_id`:
//! `accord.invoke.bad_request` (400), `accord.invoke.wrong_key` (409),
//! `accord.invoke.sign_failed` (502), and the door's own
//! (`accord.waiting`, `accord.row_refused`).

use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use ciris_persist::federation::edition2::emit::Draft;
use ciris_persist::federation::edition2::halt::{invocation_draft, InvocationTerms, InvokeKind};
use ciris_persist::prelude::Engine;
use serde::Deserialize;
use serde_json::json;

/// How long after its instant an invocation may still be presented (the
/// replay window; never the halt's reach).
pub const PRESENT_WITHIN_MS: u64 = 15 * 60 * 1000;

/// An invocation drafted for the holder whose composite public key is
/// `public_key`, at `now_ms`.
pub struct Drafted {
    /// The holder's identity reference (the key's own).
    pub holder: String,
    pub invocation_id: String,
    pub draft: Draft,
}

/// Draft `kind` for the key `public_key` (1984 bytes) is.
///
/// # Errors
/// The key does not decode, no randomness, or persist refuses the payload.
pub fn draft_for(kind: InvokeKind, public_key: &[u8], now_ms: u64) -> Result<Drafted, String> {
    let pk = ciris_crypto::composite::CompositePublicKey::from_bytes(public_key)
        .map_err(|e| format!("the composite public key does not decode: {e}"))?;
    draft_for_kid(kind, &ciris_verify_core::edition2::thumbprint(&pk), now_ms)
}

/// Draft `kind` for the holder whose key's thumbprint is `kid`: what
/// [`draft_for`] does once it has the key, for a caller that names the
/// holder by its seated record and holds no key (the device routes,
/// [`crate::accord_device`]; CIRISServer#1049).
///
/// # Errors
/// No randomness, or persist refuses the payload.
pub fn draft_for_kid(kind: InvokeKind, kid: &[u8; 32], now_ms: u64) -> Result<Drafted, String> {
    let kid = *kid;
    let holder = ciris_verify_core::edition2::identity_ref(&kid);
    let mut nonce = [0u8; 32];
    ciris_crypto::random::fill(&mut nonce).map_err(|e| format!("no randomness for the nonce: {e}"))?;
    let invocation_id = format!("inv-{}", uuid::Uuid::new_v4().simple());
    let terms = InvocationTerms {
        kind,
        holder: holder.clone(),
        accord_root: crate::accord_halt_status::ACCORD_FAMILY_KEY_ID.to_owned(),
        invocation_id: invocation_id.clone(),
        nonce,
        asserted_at_ms: now_ms,
        valid_until_ms: now_ms + PRESENT_WITHIN_MS,
        payload_digest: None,
    };
    let draft = invocation_draft(&terms, &kid).map_err(|e| e.to_string())?;
    Ok(Drafted { holder, invocation_id, draft })
}

#[derive(Deserialize)]
struct Body {
    key_id: String,
    #[serde(default)]
    usb: Option<String>,
    #[serde(default)]
    mldsa_seed: Option<String>,
    #[serde(default)]
    identity_ref: Option<String>,
    #[serde(default)]
    pkcs11: crate::accord_provision::ProvisionPkcs11,
}

fn refused(code: StatusCode, id: &'static str, detail: impl std::fmt::Display) -> Response {
    let detail = detail.to_string();
    tracing::warn!(reason = id, detail = %detail, "accord: an invocation was not made here");
    (code, Json(json!({ "error": id, "reason_id": id, "detail": detail }))).into_response()
}

async fn halt(st: State<Arc<Engine>>, body: Json<Body>) -> Response {
    invoke(InvokeKind::Constitutional, "halt", st, body).await
}

async fn drill(st: State<Arc<Engine>>, body: Json<Body>) -> Response {
    invoke(InvokeKind::Drill, "drill", st, body).await
}

async fn invoke(kind: InvokeKind, name: &'static str, State(engine): State<Arc<Engine>>, Json(body): Json<Body>) -> Response {
    let usb = body.usb.as_deref().filter(|s| !s.is_empty());
    let seed = body.mldsa_seed.as_deref().filter(|s| !s.is_empty());
    if body.key_id.trim().is_empty() || usb.is_some() == seed.is_some() {
        return refused(
            StatusCode::BAD_REQUEST,
            "accord.invoke.bad_request",
            "A holder key and exactly one key location (a USB key or a seed) are needed.",
        );
    }
    let now_ms = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0);
    let want = body.identity_ref.clone();
    let mut drafted: Option<Drafted> = None;
    let mut wrong: Option<String> = None;
    tracing::warn!(holder = %body.key_id, kind = name, "accord: opening a holder's key to sign an invocation (loopback)");
    let signed = crate::accord_sign_bytes::sign_with_holder(&body.key_id, usb, seed, &body.pkcs11, |pk| {
        let d = draft_for(kind, pk, now_ms).map_err(|e| anyhow::anyhow!(e))?;
        if let Some(w) = &want {
            if *w != d.holder {
                wrong = Some(d.holder.clone());
                anyhow::bail!("the token's key is {}, not {w}", d.holder);
            }
        }
        let bytes = d.draft.sig_structure.clone();
        drafted = Some(d);
        Ok(bytes)
    })
    .await;
    let (public_key, message, signature) = match signed {
        Ok(s) => s,
        Err(e) if wrong.is_some() => return refused(StatusCode::CONFLICT, "accord.invoke.wrong_key", e),
        Err(e) => return refused(StatusCode::BAD_GATEWAY, "accord.invoke.sign_failed", e),
    };
    let Some(d) = drafted else {
        return refused(StatusCode::BAD_GATEWAY, "accord.invoke.sign_failed", "The token did not sign. Nothing was drafted.");
    };
    // The signature is checked under the token's own key before anything is put.
    let ok = ciris_crypto::composite::CompositePublicKey::from_bytes(&public_key)
        .map_err(|e| e.to_string())
        .and_then(|pk| pk.verify(&message, &signature).map_err(|e| e.to_string()));
    if let Err(e) = ok {
        return refused(StatusCode::BAD_GATEWAY, "accord.invoke.sign_failed", format!("the signature does not verify under the token's own key: {e}"));
    }
    let statement = d.draft.assemble(signature);
    let answer = crate::accord_halt_status::put_row(&engine, &statement).await;
    let status = answer.status();
    let bytes = axum::body::to_bytes(answer.into_body(), 1 << 20).await.unwrap_or_default();
    let mut v: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
    if let Some(o) = v.as_object_mut() {
        o.insert("kind".into(), json!(name));
        o.insert("holder".into(), json!(d.holder));
        o.insert("invocation_id".into(), json!(d.invocation_id));
        o.insert("statement_hex".into(), json!(hex::encode(&statement)));
    }
    tracing::warn!(holder = %d.holder, kind = name, invocation = %d.invocation_id, status = %status,
        "accord: a holder's invocation was signed here and put through the door");
    (status, Json(v)).into_response()
}

/// `GET /v1/accord/holders` — the holders in force, as this node reads the
/// genesis bundle (persist `Engine::accord_holders`). Open, as halt-status
/// is: the roster is a public fact. A holder is its key reference; 0.6 has no
/// holder labels. 503 `accord.holders_not_judged` when the root lane cannot
/// be read (never an empty list for that).
async fn holders(State(engine): State<Arc<Engine>>) -> Response {
    match engine.accord_holders().await {
        Ok(hs) => Json(json!({
            "holders": hs.iter().map(|h| json!({
                "identity_ref": h.identity_ref,
                "hardware_class": h.hardware_class,
                "pq_custody": h.pq_custody.as_str(),
                "record": hex::encode(h.record),
            })).collect::<Vec<_>>(),
        }))
        .into_response(),
        Err(e) => refused(StatusCode::SERVICE_UNAVAILABLE, "accord.holders_not_judged", e),
    }
}

/// The routes: the two invocations loopback only, the roster open.
pub fn router(engine: Arc<Engine>) -> Router {
    Router::new()
        .route("/v1/accord/holders", axum::routing::get(holders))
        .with_state(Arc::clone(&engine))
        .merge(invoke_router(engine))
}

fn invoke_router(engine: Arc<Engine>) -> Router {
    Router::new()
        .route("/v1/accord/halt", axum::routing::post(halt))
        .route("/v1/accord/drill", axum::routing::post(drill))
        .layer(axum::middleware::from_fn(crate::auth::loopback::require_loopback))
        .with_state(engine)
}
