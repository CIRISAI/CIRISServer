//! CIRISServer#992 — **stay signed in on this device**, and **the owner sets a
//! local password**.
//!
//! A session lives a day (`SESSION_TTL_SECS`), and an app that was closed
//! longer than that came back to a sign-in screen. On a device joined by the
//! add-device code that screen had no way back to the owner at all: the
//! person key lives on the first device, and a provider sign-in nobody had
//! linked to the owner made a new Observer account.
//!
//! Two answers, both loopback only (the app on this machine):
//!
//! * `POST /v1/auth/remember` with a live session → a `remember_token` that
//!   lives [`REMEMBER_TTL_SECS`]. `POST /v1/auth/remember/session
//!   {remember_token}` turns it into a fresh session AND a new remember token
//!   (each is single use: the presented one is spent). `POST
//!   /v1/auth/remember/forget {remember_token}` ends it (sign-out). The token is
//!   kept only as its SHA-256, in the sealed session store, so it survives a
//!   restart and is no use to anyone reading the store. Works for every way of
//!   signing in, because it is keyed to the account, not the door.
//! * `POST /v1/auth/owner/password {password, username?}` with the owner's
//!   session → the owner's root account takes a local password (and, if given
//!   and free, a sign-in name), so `POST /v1/auth/login` signs the owner in on
//!   this device whatever they used first.

use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use serde::Deserialize;
use sha2::Digest as _;

use super::refusal::{owner_gate, refuse};
use super::roles::UserRole;
use super::session::{self, SessionGrant};
use super::store;
use crate::gone::persist::prelude::Engine;

/// How long a remember token stays good unused: 90 days. Each use replaces it.
pub const REMEMBER_TTL_SECS: u64 = 90 * 86_400;
const KV_PREFIX: &[u8] = b"remember:";
/// The fewest characters an owner password may have.
const MIN_PASSWORD_CHARS: usize = 8;

#[derive(Clone)]
struct RememberState {
    engine: Arc<Engine>,
}

#[derive(serde::Serialize, Deserialize)]
struct Kept {
    wa_id: String,
    exp: u64,
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn kv_key(token: &str) -> Vec<u8> {
    let mut k = KV_PREFIX.to_vec();
    k.extend_from_slice(hex::encode(sha2::Sha256::digest(token.trim().as_bytes())).as_bytes());
    k
}

fn new_token() -> String {
    use base64::Engine as _;
    let mut raw = [0u8; 32];
    ciris_crypto::random::fill(&mut raw).expect("CSPRNG for a remember token");
    format!("rem:{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw))
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::trim)
}

fn loopback_only() -> Response {
    refuse(StatusCode::FORBIDDEN, "auth.loopback_only", "This can only be done on the device itself, not over the network.")
}

fn store_unavailable() -> Response {
    refuse(
        StatusCode::SERVICE_UNAVAILABLE,
        "auth.remember.store_unavailable",
        "This device can't keep a sign-in right now (its sealed session store is not open).",
    )
}

/// Mint and keep a remember token for `wa_id`.
async fn keep_new(wa_id: &str) -> Result<String, ()> {
    use ciris_persist::encrypted_kv::EncryptedKVStore as _;
    let Some(kv) = session::session_kv() else { return Err(()) };
    let token = new_token();
    let kept = Kept { wa_id: wa_id.to_owned(), exp: now_unix().saturating_add(REMEMBER_TTL_SECS) };
    let v = serde_json::to_vec(&kept).map_err(|_| ())?;
    kv.put(session::SESSION_KV_NS, &kv_key(&token), &v).await.map_err(|e| {
        tracing::warn!(error = %e, "remember: the token was not kept");
    })?;
    Ok(token)
}

/// `POST /v1/auth/remember` — a live session asks to stay signed in here.
async fn remember(
    State(st): State<RememberState>,
    headers: HeaderMap,
    axum::Extension(loopback): axum::Extension<LoopbackFlag>,
) -> Response {
    if !loopback.0 {
        return loopback_only();
    }
    let Some(token) = bearer(&headers) else {
        return refuse(StatusCode::UNAUTHORIZED, "auth.session.missing_bearer", "missing or malformed bearer token");
    };
    let caller = match session::resolve_bearer(&st.engine, token).await {
        Ok(Some(c)) if c.actor.is_none() => c,
        // A delegated grant acts for the owner; it does not get to stay.
        Ok(Some(_)) => return refuse(StatusCode::FORBIDDEN, "auth.remember.delegated", "A delegated grant can't be kept signed in."),
        Ok(None) => return refuse(StatusCode::UNAUTHORIZED, "auth.remember.session_invalid", "invalid or expired session"),
        Err(_) => return store_unavailable(),
    };
    match keep_new(&caller.wa_id).await {
        Ok(t) => {
            tracing::info!(wa_id = %caller.wa_id, "remember: this device stays signed in");
            (StatusCode::OK, Json(serde_json::json!({ "remember_token": t, "expires_in": REMEMBER_TTL_SECS }))).into_response()
        }
        Err(()) => store_unavailable(),
    }
}

#[derive(Deserialize)]
struct TokenBody {
    remember_token: String,
}

#[derive(serde::Serialize)]
struct RememberedSession {
    #[serde(flatten)]
    session: SessionGrant,
    remember_token: String,
    remember_expires_in: u64,
}

/// `POST /v1/auth/remember/session {remember_token}` — a fresh session.
async fn remembered_session(
    State(st): State<RememberState>,
    axum::Extension(loopback): axum::Extension<LoopbackFlag>,
    body: axum::body::Bytes,
) -> Response {
    use ciris_persist::encrypted_kv::EncryptedKVStore as _;
    if !loopback.0 {
        return loopback_only();
    }
    let Ok(b) = serde_json::from_slice::<TokenBody>(&body) else {
        return refuse(StatusCode::BAD_REQUEST, "auth.remember.bad_request", "The request couldn't be read.");
    };
    let Some(kv) = session::session_kv() else { return store_unavailable() };
    let key = kv_key(&b.remember_token);
    let kept = match kv.get(session::SESSION_KV_NS, &key).await {
        Ok(Some(v)) => serde_json::from_slice::<Kept>(&v).ok(),
        Ok(None) => None,
        Err(_) => return store_unavailable(),
    };
    // Spent either way: a token is good once.
    let _ = kv.delete(session::SESSION_KV_NS, &key).await;
    let Some(kept) = kept.filter(|k| k.exp > now_unix()) else {
        return refuse(StatusCode::UNAUTHORIZED, "auth.remember.unknown", "This device is no longer kept signed in. Sign in again.");
    };
    let cert = match store::get(&st.engine, &kept.wa_id).await {
        Ok(Some(c)) if c.active => c,
        Ok(_) => return refuse(StatusCode::UNAUTHORIZED, "auth.remember.account_inactive", "The account this device was signed in to is gone or turned off."),
        Err(_) => return store_unavailable(),
    };
    let role = UserRole::from_wa_role(cert.role);
    let Ok(next) = keep_new(&cert.wa_id).await else { return store_unavailable() };
    tracing::info!(wa_id = %cert.wa_id, "remember: a kept sign-in opened a session");
    (
        StatusCode::OK,
        Json(RememberedSession {
            session: SessionGrant::issue(&cert.wa_id, &role),
            remember_token: next,
            remember_expires_in: REMEMBER_TTL_SECS,
        }),
    )
        .into_response()
}

/// `POST /v1/auth/remember/forget {remember_token}` — stop keeping it.
async fn forget(axum::Extension(loopback): axum::Extension<LoopbackFlag>, body: axum::body::Bytes) -> Response {
    use ciris_persist::encrypted_kv::EncryptedKVStore as _;
    if !loopback.0 {
        return loopback_only();
    }
    let Ok(b) = serde_json::from_slice::<TokenBody>(&body) else {
        return refuse(StatusCode::BAD_REQUEST, "auth.remember.bad_request", "The request couldn't be read.");
    };
    let Some(kv) = session::session_kv() else { return store_unavailable() };
    let _ = kv.delete(session::SESSION_KV_NS, &kv_key(&b.remember_token)).await;
    (StatusCode::OK, Json(serde_json::json!({ "forgotten": true }))).into_response()
}

/// The word an app looks for in `features` before it offers this.
pub const FEATURE_END_ALL: &str = "auth:end-all-sessions";
/// And this one before it offers what one account does with its own ways to sign
/// in: `POST /v1/auth/sessions/end`, `GET /v1/auth/oauth/links`,
/// `POST /v1/auth/oauth/unlink`.
pub const FEATURE_OWN_SIGN_INS: &str = "auth:own-sign-ins";

/// Remove every kept sign-in ("stay signed in") of this device.
async fn forget_every() -> Result<(), String> {
    use ciris_persist::encrypted_kv::EncryptedKVStore as _;
    let Some(kv) = session::session_kv() else { return Ok(()) };
    let rows = kv.scan(session::SESSION_KV_NS, KV_PREFIX).await.map_err(|e| e.to_string())?;
    for (key, _) in rows {
        kv.delete(session::SESSION_KV_NS, &key).await.map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Remove every kept sign-in of one account. One that can't be read goes, too.
async fn forget_of(wa_id: &str) -> Result<(), String> {
    use ciris_persist::encrypted_kv::EncryptedKVStore as _;
    let Some(kv) = session::session_kv() else { return Ok(()) };
    let rows = kv.scan(session::SESSION_KV_NS, KV_PREFIX).await.map_err(|e| e.to_string())?;
    for (key, v) in rows {
        if serde_json::from_slice::<Kept>(&v).map_or(true, |k| k.wa_id == wa_id) {
            kv.delete(session::SESSION_KV_NS, &key).await.map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

/// Every session and every kept sign-in of one account ends; `keep` is the token
/// that goes on. In the order of [`end_all`], for its reason.
///
/// # Errors
/// Something could not be kept or removed; a sign-in may still stand.
pub(crate) async fn end_account(wa_id: &str, keep: Option<&str>) -> Result<(), String> {
    forget_of(wa_id).await?;
    session::end_sessions_of(wa_id, keep).await?;
    forget_of(wa_id).await?;
    tracing::info!(%wa_id, kept_the_asker = keep.is_some(), "every session and every kept sign-in of this account has ended");
    Ok(())
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct EndBody {
    /// Whose; absent: the caller's own.
    #[serde(default)]
    wa_id: Option<String>,
    /// The session it is asked with goes on (one's own only).
    #[serde(default)]
    keep_this: bool,
}

/// `POST /v1/auth/sessions/end {wa_id?, keep_this?}`: every session and every
/// kept sign-in of ONE account ends. One's own with any session of it; another
/// account's with the owner's.
async fn end_one(State(st): State<RememberState>, headers: HeaderMap, body: axum::body::Bytes) -> Response {
    let Some(token) = bearer(&headers) else { return owner_gate::missing_bearer() };
    let caller = match session::resolve_bearer(&st.engine, token).await {
        Ok(Some(c)) if c.actor.is_none() => c,
        Ok(Some(_)) => return owner_gate::not_owner("A delegated grant can't end anybody's sessions."),
        Ok(None) => return owner_gate::invalid_session(),
        Err(e) => return owner_gate::store_unavailable(e),
    };
    let asked = if body.iter().all(u8::is_ascii_whitespace) {
        EndBody::default()
    } else {
        match serde_json::from_slice::<EndBody>(&body) {
            Ok(b) => b,
            Err(_) => return refuse(StatusCode::BAD_REQUEST, "auth.remember.bad_request", "The request couldn't be read."),
        }
    };
    let wa_id = asked.wa_id.as_deref().map(str::trim).filter(|w| !w.is_empty()).unwrap_or(&caller.wa_id);
    let own = wa_id == caller.wa_id;
    if !own && caller.role != UserRole::SystemAdmin {
        return owner_gate::not_owner("Only the owner can sign somebody else out of this device.");
    }
    if !own {
        match store::get(&st.engine, wa_id).await {
            Ok(Some(_)) => {}
            Ok(None) => return refuse(StatusCode::NOT_FOUND, "auth.remember.no_such_account", "There is no such account on this device."),
            Err(_) => return store_unavailable(),
        }
    }
    match end_account(wa_id, (own && asked.keep_this).then_some(token)).await {
        Ok(()) => (StatusCode::OK, Json(serde_json::json!({ "ended": true, "wa_id": wa_id }))).into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "the sessions of an account could not be ended");
            store_unavailable()
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct EndAllBody {
    /// The one who asks goes on: the answer carries a new session.
    #[serde(default)]
    keep_this: bool,
}

/// `POST /v1/auth/sessions/end-all {keep_this?}` — **sign out everywhere**: every
/// session and every kept sign-in of this device ends, of everybody who has an
/// account on it. The owner's session is needed; it may come over the network.
///
/// Kept sign-ins go first: one that stayed would open a session again after the
/// answer said that all had ended. When they can't be removed nothing has ended
/// and the answer says so.
async fn end_all(State(st): State<RememberState>, headers: HeaderMap, body: axum::body::Bytes) -> Response {
    let Some(token) = bearer(&headers) else { return owner_gate::missing_bearer() };
    let owner = match session::resolve_bearer(&st.engine, token).await {
        Ok(Some(c)) if c.role == UserRole::SystemAdmin && c.actor.is_none() => c,
        Ok(Some(_)) => return owner_gate::not_owner("Only the owner can sign everybody out of this device."),
        Ok(None) => return owner_gate::invalid_session(),
        Err(e) => return owner_gate::store_unavailable(e),
    };
    let asked = if body.iter().all(u8::is_ascii_whitespace) {
        EndAllBody::default()
    } else {
        match serde_json::from_slice::<EndAllBody>(&body) {
            Ok(b) => b,
            Err(_) => return refuse(StatusCode::BAD_REQUEST, "auth.remember.bad_request", "The request couldn't be read."),
        }
    };
    if let Err(e) = forget_every().await {
        tracing::warn!(error = %e, "sign out everywhere: a kept sign-in could not be removed; nothing has ended");
        return store_unavailable();
    }
    if let Err(e) = session::end_every_session().await {
        tracing::warn!(error = %e, "sign out everywhere: the new secret could not be kept; no session has ended");
        return store_unavailable();
    }
    // One that was made while the first pass ran.
    if let Err(e) = forget_every().await {
        tracing::warn!(error = %e, "sign out everywhere: a sign-in kept in the meantime could not be removed");
        return store_unavailable();
    }
    tracing::info!(wa_id = %owner.wa_id, kept_the_asker = asked.keep_this, "every session and every kept sign-in of this device has ended");
    let mut answer = serde_json::json!({ "ended": true });
    if asked.keep_this {
        answer["session"] = serde_json::json!(SessionGrant::issue(&owner.wa_id, &owner.role));
    }
    (StatusCode::OK, Json(answer)).into_response()
}

#[derive(Deserialize)]
struct PasswordBody {
    password: String,
    #[serde(default)]
    username: Option<String>,
}

/// `POST /v1/auth/owner/password {password, username?}` — the owner's root
/// account takes a local password on this node.
async fn owner_password(
    State(st): State<RememberState>,
    headers: HeaderMap,
    axum::Extension(loopback): axum::Extension<LoopbackFlag>,
    body: axum::body::Bytes,
) -> Response {
    if !loopback.0 {
        return loopback_only();
    }
    let Some(token) = bearer(&headers) else {
        return refuse(StatusCode::UNAUTHORIZED, "auth.owner_gate.missing_bearer", "You are not signed in. Sign in as this device's owner, then try again.");
    };
    let owner = match session::resolve_bearer(&st.engine, token).await {
        Ok(Some(c)) if c.role == UserRole::SystemAdmin && c.wa_id.starts_with("wa-root-") && c.actor.is_none() => c,
        Ok(Some(_)) => return refuse(StatusCode::FORBIDDEN, "auth.owner_password.not_owner", "Only the owner can set the owner's password."),
        Ok(None) => return refuse(StatusCode::UNAUTHORIZED, "auth.owner_gate.invalid_session", "Your session is no longer valid. Sign in again to continue."),
        Err(_) => return store_unavailable(),
    };
    let Ok(b) = serde_json::from_slice::<PasswordBody>(&body) else {
        return refuse(StatusCode::BAD_REQUEST, "auth.owner_password.bad_request", "The request couldn't be read.");
    };
    if b.password.chars().count() < MIN_PASSWORD_CHARS {
        return refuse(StatusCode::BAD_REQUEST, "auth.owner_password.too_short", "The password needs at least 8 characters.");
    }
    let mut cert = match store::get(&st.engine, &owner.wa_id).await {
        Ok(Some(c)) if c.active => c,
        Ok(_) => return refuse(StatusCode::CONFLICT, "auth.owner_login.no_owner_account", "This device's owner account is missing or inactive."),
        Err(_) => return store_unavailable(),
    };
    if let Some(name) = b.username.as_deref().map(str::trim).filter(|n| !n.is_empty()) {
        match store::resolve_login(&st.engine, name).await {
            Ok(Some(other)) if other.wa_id != cert.wa_id => {
                return refuse(StatusCode::CONFLICT, "auth.owner_password.username_taken", "That sign-in name belongs to another account here.");
            }
            Ok(_) => cert.name = name.to_owned(),
            Err(_) => return store_unavailable(),
        }
    }
    cert.password_hash = Some(session::hash_password(&b.password));
    if store::upsert(&st.engine, cert).await.is_err() {
        return store_unavailable();
    }
    tracing::info!(wa_id = %owner.wa_id, "owner password set: the owner can sign in here with a local password");
    // A new password is for whoever knows it: what was signed in before ends,
    // but for the session it was set with.
    let others_ended = end_account(&owner.wa_id, Some(token)).await;
    if let Err(e) = &others_ended {
        tracing::warn!(error = %e, "owner password set, but the account's other sessions could not be ended");
    }
    (StatusCode::OK, Json(serde_json::json!({ "password_set": true, "wa_id": owner.wa_id, "others_ended": others_ended.is_ok() }))).into_response()
}

/// Whether the caller came over loopback, put on the request by
/// [`with_loopback`] so the handlers above take it as an extension.
#[derive(Clone, Copy)]
struct LoopbackFlag(bool);

async fn with_loopback(mut req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let lb = super::loopback::caller_is_loopback(req.extensions(), req.headers());
    req.extensions_mut().insert(LoopbackFlag(lb));
    next.run(req).await
}

/// `POST /v1/auth/remember`, `/v1/auth/remember/session`,
/// `/v1/auth/remember/forget`, `/v1/auth/sessions/end-all`, `/v1/auth/owner/password`.
pub fn router(engine: Arc<Engine>) -> Router {
    Router::new()
        .route("/v1/auth/remember", axum::routing::post(remember))
        .route("/v1/auth/remember/session", axum::routing::post(remembered_session))
        .route("/v1/auth/remember/forget", axum::routing::post(forget))
        .route("/v1/auth/sessions/end-all", axum::routing::post(end_all))
        .route("/v1/auth/sessions/end", axum::routing::post(end_one))
        .route("/v1/auth/owner/password", axum::routing::post(owner_password))
        .layer(axum::middleware::from_fn(with_loopback))
        .with_state(RememberState { engine })
}
