//! 0.6 rev 16 — **the owner logs in with their key.**
//!
//! A claimed 0.6 node had no way to give its owner a session without a
//! password: the claim's session was the only one, and it died with the
//! process. Here the owner's own key signs a node-issued challenge:
//!
//! 1. `POST /v1/auth/owner/challenge` → `{challenge, node_key_id, expires_in}`.
//!    The challenge is 32 random bytes (base64url), single use, live
//!    [`CHALLENGE_TTL_SECS`].
//! 2. The owner signs [`login_message`]`(node_key_id, challenge)` with their
//!    composite key (ML-DSA-65 + Ed25519, persist's `sign_composite`).
//! 3. `POST /v1/auth/owner/login` `{key_id, challenge, signature_base64}` → the
//!    same body `POST /v1/auth/login` answers (`access_token`, `token_type`,
//!    `expires_in`, `role`, `user_id`).
//!
//! The node checks, in order: the challenge is one it issued and still live
//! (consumed here); `key_id` is a live key of this node's owner
//! (`auth::ownership::node_owner` of the node's wire identity): their first key
//! or that of a device they added (CIRISServer#1171). Any other key, however
//! valid, and one that was taken off their list, is
//! `auth.owner_login.not_the_owner`; the signature verifies under the composite
//! key the held `key:record` of `key_id` carries; the owner's root account
//! (`wa-root-<owner>`, written at claim) exists and is active. Then a session
//! for that account, `SYSTEM_ADMIN`, the standard lifetime, and `signed_by`:
//! the key that signed.
//!
//! CLI: `ciris-server login --home <owner home> --target-url <http://host:port>`.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::gone::persist::prelude::Engine;

use super::refusal::refuse;

/// How long a challenge stays live.
pub const CHALLENGE_TTL_SECS: u64 = 120;
/// At most this many live challenges are held (the oldest is dropped).
const MAX_LIVE_CHALLENGES: usize = 256;
/// The domain tag of the signed message.
pub const LOGIN_DOMAIN: &str = "CIRIS-OWNER-LOGIN-V1";

/// The bytes the owner signs: `CIRIS-OWNER-LOGIN-V1 0x00 node_key_id 0x00 challenge`.
#[must_use]
pub fn login_message(node_key_id: &str, challenge: &str) -> Vec<u8> {
    let mut m = Vec::with_capacity(LOGIN_DOMAIN.len() + node_key_id.len() + challenge.len() + 2);
    m.extend_from_slice(LOGIN_DOMAIN.as_bytes());
    m.push(0);
    m.extend_from_slice(node_key_id.as_bytes());
    m.push(0);
    m.extend_from_slice(challenge.as_bytes());
    m
}

static CHALLENGES: LazyLock<Mutex<HashMap<String, Instant>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

fn issue_challenge() -> String {
    let mut raw = [0u8; 32];
    ciris_crypto::random::fill(&mut raw).expect("CSPRNG for the owner-login challenge");
    let c = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw);
    let now = Instant::now();
    let mut m = CHALLENGES.lock().expect("challenge lock");
    m.retain(|_, exp| *exp > now);
    if m.len() >= MAX_LIVE_CHALLENGES {
        if let Some(oldest) = m.iter().min_by_key(|(_, e)| **e).map(|(k, _)| k.clone()) {
            m.remove(&oldest);
        }
    }
    m.insert(c.clone(), now + Duration::from_secs(CHALLENGE_TTL_SECS));
    c
}

/// Consume `c`: `true` iff it was issued here and is still live.
fn take_challenge(c: &str) -> bool {
    let mut m = CHALLENGES.lock().expect("challenge lock");
    matches!(m.remove(c), Some(exp) if exp > Instant::now())
}

async fn node_key_id(engine: &Engine) -> Option<String> {
    match crate::node_key::wire_identity() {
        Some(w) => Some(w.to_owned()),
        None => engine.local_derived_key_id().await.ok(),
    }
}

#[derive(Clone)]
struct OwnerLoginState {
    engine: Arc<Engine>,
}

#[derive(Serialize)]
struct ChallengeResponse {
    challenge: String,
    node_key_id: String,
    domain: &'static str,
    expires_in: u64,
}

async fn challenge(State(st): State<OwnerLoginState>) -> Response {
    let Some(node) = node_key_id(&st.engine).await else {
        return refuse(StatusCode::SERVICE_UNAVAILABLE, "auth.owner_login.node_unresolved", "This device can't identify itself right now.");
    };
    (
        StatusCode::OK,
        Json(ChallengeResponse {
            challenge: issue_challenge(),
            node_key_id: node,
            domain: LOGIN_DOMAIN,
            expires_in: CHALLENGE_TTL_SECS,
        }),
    )
        .into_response()
}

#[derive(Deserialize)]
struct LoginRequest {
    key_id: String,
    challenge: String,
    signature_base64: String,
}

/// The session, and which of the owner's keys signed for it.
#[derive(Serialize)]
struct OwnerSession {
    #[serde(flatten)]
    session: super::session::SessionGrant,
    signed_by: String,
}

async fn login(State(st): State<OwnerLoginState>, body: axum::body::Bytes) -> Response {
    let req: LoginRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return crate::auth::refusal::refuse_detail(StatusCode::BAD_REQUEST, "auth.owner_login.bad_request", "The sign-in request couldn't be read.", e),
    };
    if !take_challenge(&req.challenge) {
        return refuse(
            StatusCode::UNAUTHORIZED,
            "auth.owner_login.challenge_unknown",
            "That sign-in challenge expired or was already used. Try again.",
        );
    }
    let Some(node) = node_key_id(&st.engine).await else {
        return refuse(StatusCode::SERVICE_UNAVAILABLE, "auth.owner_login.node_unresolved", "This device can't identify itself right now.");
    };
    let owner = match crate::auth::ownership::node_owner(&st.engine, &node).await {
        Ok(Some(o)) => o,
        Ok(None) => return refuse(StatusCode::FORBIDDEN, "auth.owner_login.unowned", "This device has no owner yet."),
        Err(e) => return crate::auth::refusal::refuse_detail(StatusCode::SERVICE_UNAVAILABLE, "auth.owner_login.owner_unreadable", "This device couldn't read who owns it.", e),
    };
    match crate::own_devices::owner_key(&st.engine, &owner, &req.key_id).await {
        Ok(true) => {}
        Ok(false) => {
            tracing::info!(presented = %req.key_id, "owner login refused: no live key of this node's owner");
            return refuse(StatusCode::FORBIDDEN, "auth.owner_login.not_the_owner", "That key isn't this device's owner.");
        }
        Err(e) => return crate::auth::refusal::refuse_detail(StatusCode::SERVICE_UNAVAILABLE, "auth.owner_login.owner_unreadable", "This device couldn't read who owns it.", e),
    }
    let held = match crate::held_key::held(st.engine.federation_directory().as_ref(), &req.key_id).await {
        Ok(Some(h)) => h,
        Ok(None) => return refuse(StatusCode::CONFLICT, "auth.owner_login.no_key_record", "This device doesn't hold its owner's key yet."),
        Err(e) => return crate::auth::refusal::refuse_detail(StatusCode::SERVICE_UNAVAILABLE, "auth.owner_login.owner_unreadable", "This device couldn't read who owns it.", e),
    };
    let Ok(pk) = ciris_crypto::composite::CompositePublicKey::from_halves(&held.ml_dsa_65, &held.ed25519) else {
        return refuse(StatusCode::CONFLICT, "auth.owner_login.no_key_record", "This device doesn't hold its owner's key yet.");
    };
    // The name is the key's own thumbprint; a record that says otherwise is not that key's.
    if ciris_verify_core::edition2::identity_ref(&ciris_verify_core::edition2::thumbprint(&pk)) != req.key_id {
        return refuse(StatusCode::CONFLICT, "auth.owner_login.no_key_record", "This device doesn't hold its owner's key yet.");
    }
    let Ok(sig) = base64::engine::general_purpose::STANDARD
        .decode(req.signature_base64.trim())
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(req.signature_base64.trim()))
    else {
        return refuse(StatusCode::BAD_REQUEST, "auth.owner_login.bad_request", "The sign-in request couldn't be read.");
    };
    if pk.verify(&login_message(&node, &req.challenge), &sig).is_err() {
        return refuse(StatusCode::UNAUTHORIZED, "auth.owner_login.bad_signature", "The sign-in signature doesn't match the owner's key.");
    }
    let wa_id = format!("wa-root-{owner}");
    match super::store::get(&st.engine, &wa_id).await {
        Ok(Some(c)) if c.active => {}
        Ok(_) => {
            return refuse(
                StatusCode::CONFLICT,
                "auth.owner_login.no_owner_account",
                "This device's owner account is missing or inactive.",
            )
        }
        Err(e) => return crate::auth::refusal::refuse_detail(StatusCode::SERVICE_UNAVAILABLE, "auth.owner_login.store_unavailable", "This device couldn't read its owner's account.", e),
    }
    tracing::info!(%wa_id, signed_by = %req.key_id, first_key = req.key_id == owner, "owner login ok (key-signed challenge)");
    (
        StatusCode::OK,
        Json(OwnerSession {
            session: super::session::SessionGrant::issue(&wa_id, &super::roles::UserRole::SystemAdmin),
            signed_by: req.key_id,
        }),
    )
        .into_response()
}

/// `POST /v1/auth/owner/challenge`, `POST /v1/auth/owner/login`.
pub fn router(engine: Arc<Engine>) -> Router {
    Router::new()
        .route("/v1/auth/owner/challenge", axum::routing::post(challenge))
        .route("/v1/auth/owner/login", axum::routing::post(login))
        .with_state(OwnerLoginState { engine })
}

/// The CLI side: ask `target` for a challenge, sign it with `signer` (the
/// owner's key), post the login. Answers the response body.
///
/// # Errors
/// Transport failures and any non-200 answer, by its body.
pub async fn login_remote(
    http: &reqwest::Client,
    target: &str,
    signer: &crate::gone::persist::prelude::LocalSigner,
    key_id: &str,
) -> anyhow::Result<serde_json::Value> {
    let target = target.trim_end_matches('/');
    let ch: serde_json::Value = http
        .post(format!("{target}/v1/auth/owner/challenge"))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let challenge = ch["challenge"].as_str().ok_or_else(|| anyhow::anyhow!("no challenge: {ch}"))?;
    let node = ch["node_key_id"].as_str().ok_or_else(|| anyhow::anyhow!("no node_key_id: {ch}"))?;
    let sig = signer
        .sign_composite(&login_message(node, challenge))
        .await
        .map_err(|e| anyhow::anyhow!("sign the challenge: {e}"))?;
    let resp = http
        .post(format!("{target}/v1/auth/owner/login"))
        .json(&serde_json::json!({
            "key_id": key_id,
            "challenge": challenge,
            "signature_base64": base64::engine::general_purpose::STANDARD.encode(sig),
        }))
        .send()
        .await?;
    let status = resp.status();
    let body: serde_json::Value = resp.json().await.unwrap_or_default();
    if !status.is_success() {
        anyhow::bail!("owner login refused ({status}): {body}");
    }
    Ok(body)
}
