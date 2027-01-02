//! `POST /v1/self/emergency-shutdown/compose` and `.../resume/compose` — **the
//! owner signs an emergency shutdown command, or the RESUME that clears it** for an agent on this node.
//!
//! The agent verifies a shutdown command (`POST /v1/emergency/shutdown` on the
//! agent) but holds no person's key, and no client holds one either: the
//! person's composite pair is opened by this process. So this process
//! composes the command: owner session, loopback caller, signed with the
//! owner's own key under the `ciris.emergency_shutdown.v1` signing domain.
//! The caller posts the answer to the agent unchanged.
//!
//! **The signed bytes** are the agent's (its verifier rebuilds them from the
//! parsed command, so they must be exactly this): the JSON object with all
//! seven members in key order, no whitespace, an absent `expires_at` or
//! `target_agent_id` as `null`:
//! `command_id, command_type, expires_at, issued_at, reason, signer_key_id,
//! target_agent_id`. `command_type` is `SHUTDOWN_NOW` or `RESUME`; instants are RFC 3339
//! UTC in whole seconds with `Z`. The one composite (ML-DSA-65-Ed25519, 3373
//! bytes) is over persist's `domain_preimage(EmergencyShutdown, bytes)` and
//! travels as padded standard base64 under `signature`.
//!
//! The path is under `/v1/self` because an embedded agent owns `/v1/emergency`
//! (the node proxies that prefix to it, and refuses to start on a collision).
//!
//! **Any live key of the owner signs** (CIRISServer#1171): the person's first
//! key where this is their first device, else the key of this device, once it
//! is on the owner's list. `signer_key_id` names the key that signed, and the
//! agent asks `ciris_server.owner_key` whose live key that is. A device that
//! holds no live key of its owner (a server, a device that was taken off)
//! answers `emergency.compose.no_owner_key`; that owner signs on their device.

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use base64::Engine as _;
use ciris_persist::federation::edition2::signing_domain::{domain_preimage, SigningDomain};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::contacts_chat::ChatState;
use crate::rooms::Writer;

/// The owner's stop.
pub const SHUTDOWN_NOW: &str = "SHUTDOWN_NOW";
/// The owner clears their stop (same family, same domain: `command_type` is
/// inside the signed bytes, so a stop is never replayed as a resume).
pub const RESUME: &str = "RESUME";

/// A shutdown command before its signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    /// Unique per command (minted here).
    pub command_id: String,
    /// [`SHUTDOWN_NOW`] or [`RESUME`].
    pub command_type: String,
    /// When it stops being valid, if it does.
    pub expires_at: Option<String>,
    /// When it was signed.
    pub issued_at: String,
    /// Why.
    pub reason: String,
    /// The key that signed, by its identity reference.
    pub signer_key_id: String,
    /// The agent it is for; `None` is whichever agent receives it.
    pub target_agent_id: Option<String>,
}

fn js(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_owned())
}

fn js_opt(s: Option<&str>) -> String {
    s.map_or_else(|| "null".to_owned(), js)
}

impl Command {
    /// The bytes the signature is over (see the module doc).
    #[must_use]
    pub fn signed_bytes(&self) -> Vec<u8> {
        format!(
            "{{\"command_id\":{},\"command_type\":{},\"expires_at\":{},\"issued_at\":{},\"reason\":{},\"signer_key_id\":{},\"target_agent_id\":{}}}",
            js(&self.command_id),
            js(&self.command_type),
            js_opt(self.expires_at.as_deref()),
            js(&self.issued_at),
            js(&self.reason),
            js(&self.signer_key_id),
            js_opt(self.target_agent_id.as_deref()),
        )
        .into_bytes()
    }

    /// The command as the agent's route takes it, `signature` filled.
    #[must_use]
    pub fn document(&self, signature: &[u8]) -> Value {
        json!({
            "command_id": self.command_id,
            "command_type": self.command_type,
            "expires_at": self.expires_at,
            "issued_at": self.issued_at,
            "reason": self.reason,
            "signer_key_id": self.signer_key_id,
            "target_agent_id": self.target_agent_id,
            "signature": base64::engine::general_purpose::STANDARD.encode(signature),
        })
    }
}

fn whole_seconds(t: chrono::DateTime<chrono::Utc>) -> String {
    t.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

/// Compose and sign a shutdown command as `pen`, at `now`.
///
/// # Errors
/// `(reason_id, message)`: an empty reason, an `expires_at` that is not an
/// RFC 3339 instant after `now`, or the signer's refusal.
pub async fn compose(
    pen: &Writer,
    command_type: &str,
    reason: &str,
    target_agent_id: Option<&str>,
    expires_at: Option<&str>,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<Value, (&'static str, String)> {
    // A stop or a resume is one step with no field in the app: its reason
    // defaults. A sent reason always stands.
    let reason = match (reason.trim(), command_type) {
        ("", RESUME) => "owner resumes the agent",
        ("", SHUTDOWN_NOW) => "owner stops the agent",
        (r, _) => r,
    };
    if reason.is_empty() {
        return Err(("emergency.compose.reason_required", "Say why you are stopping your AI assistant.".into()));
    }
    // CC 7.5.5: a command is accepted only if issued later than the last one
    // accepted. Two commands composed here never carry the same second.
    let now = later_than_the_last(now);
    let expires_at = match expires_at {
        None => None,
        Some(s) => {
            let t = chrono::DateTime::parse_from_rfc3339(s)
                .map_err(|e| {
                    tracing::info!(error = %e, "emergency compose: expires_at is not an RFC 3339 instant");
                    ("emergency.compose.bad_expires_at", "Choose an end time later than now.".into())
                })?
                .with_timezone(&chrono::Utc);
            if t <= now {
                return Err(("emergency.compose.bad_expires_at", "Choose an end time later than now.".into()));
            }
            Some(whole_seconds(t))
        }
    };
    let cmd = Command {
        command_id: format!("cmd-{}", uuid::Uuid::new_v4().simple()),
        command_type: command_type.to_owned(),
        expires_at,
        issued_at: whole_seconds(now),
        reason: reason.to_owned(),
        signer_key_id: pen.key_ref(),
        target_agent_id: target_agent_id.map(str::to_owned).filter(|s| !s.is_empty()),
    };
    let preimage = domain_preimage(SigningDomain::EmergencyShutdown, &cmd.signed_bytes());
    let sig = pen
        .signer()
        .sign_composite(&preimage)
        .await
        .map_err(|e| ("emergency.compose.sign_failed", format!("the owner's key did not sign: {e}")))?;
    Ok(cmd.document(&sig))
}

/// `now`, or one second after the last instant this node issued a command
/// at, whichever is later; remembered.
fn later_than_the_last(now: chrono::DateTime<chrono::Utc>) -> chrono::DateTime<chrono::Utc> {
    static LAST: std::sync::Mutex<i64> = std::sync::Mutex::new(i64::MIN);
    let mut last = LAST.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let secs = now.timestamp().max(last.saturating_add(1));
    *last = secs;
    chrono::DateTime::from_timestamp(secs, 0).unwrap_or(now)
}

#[derive(Deserialize)]
struct Body {
    #[serde(default)]
    reason: String,
    #[serde(default)]
    target_agent_id: Option<String>,
    #[serde(default)]
    expires_at: Option<String>,
}

async fn stop(st: State<ChatState>, headers: HeaderMap, body: Option<Json<Body>>) -> Response {
    let body = body.unwrap_or_else(|| Json(Body { reason: String::new(), target_agent_id: None, expires_at: None }));
    route(SHUTDOWN_NOW, st, headers, body).await
}

async fn resume(st: State<ChatState>, headers: HeaderMap, body: Option<Json<Body>>) -> Response {
    let body = body.unwrap_or_else(|| Json(Body { reason: String::new(), target_agent_id: None, expires_at: None }));
    route(RESUME, st, headers, body).await
}

/// The pen of a live key of the owner on this device ([`crate::communities::chat_pen_of`]:
/// the person's own, else this device's), or the refusal in words about the stop.
async fn live_pen(st: &ChatState, headers: &HeaderMap, owner: &crate::contacts_chat::Owner) -> Result<Writer, Response> {
    let no_key = |why: String| {
        tracing::warn!(%why, "the owner's stop or resume can't be signed on this device");
        crate::auth::refusal::refuse(
            StatusCode::FORBIDDEN,
            "emergency.compose.no_owner_key",
            "This device can't sign for its owner. Use one of your other devices.",
        )
    };
    let pen = match crate::communities::person_pen(st, headers, owner).await {
        Ok(w) => w,
        Err(why) => match st.rooms.seated_device_pen(&owner.key_id).await {
            Ok(Some(w)) => w,
            Ok(None) => return Err(no_key(why)),
            Err(e) => return Err(no_key(format!("{why}; this device's own key: {e:?}"))),
        },
    };
    // The first key too: it may have been taken off the list from elsewhere.
    match crate::own_devices::owner_key(&st.engine, &owner.key_id, &pen.key_ref()).await {
        Ok(true) => Ok(pen),
        Ok(false) => Err(no_key("the key here is not on the owner's list".into())),
        Err(e) => Err(crate::auth::refusal::refuse_detail(
            StatusCode::SERVICE_UNAVAILABLE,
            "emergency.compose.list_unreadable",
            "This device couldn't read its owner's list of devices.",
            e,
        )),
    }
}

async fn route(command_type: &'static str, State(st): State<ChatState>, headers: HeaderMap, Json(body): Json<Body>) -> Response {
    let owner = match crate::contacts_chat::require_owner(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    // Only the owner's own session: a delegate never stops or restarts the
    // owner's agent in the owner's name.
    if owner.caller.actor.is_some() {
        return crate::auth::refusal::refuse(
            StatusCode::FORBIDDEN,
            "emergency.compose.delegated_session",
            "Only the owner can stop or resume their AI assistant; a delegated session can't.",
        );
    }
    let pen = match live_pen(&st, &headers, &owner).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    // CC 7.5.5: a command names the one agent it is for. Unsent, it is the
    // agent this node carries (none on a node with no agent: the command then
    // names nobody, which an agent accepts for a stop and refuses for a resume).
    let target: Option<String> = body
        .target_agent_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| crate::node_key::actor_identity().map(str::to_owned));
    match compose(&pen, command_type, &body.reason, target.as_deref(), body.expires_at.as_deref(), chrono::Utc::now()).await {
        Ok(v) => {
            tracing::warn!(signer = %pen.key_ref(), command_id = %v["command_id"], command_type, "an emergency command was composed and signed by the owner");
            (StatusCode::OK, Json(v)).into_response()
        }
        Err((reason_id, msg)) => {
            let code = if reason_id == "emergency.compose.sign_failed" { StatusCode::INTERNAL_SERVER_ERROR } else { StatusCode::BAD_REQUEST };
            (code, Json(json!({ "error": msg, "reason_id": reason_id }))).into_response()
        }
    }
}

/// The routes: the owner's own session, from wherever the owner reaches this
/// node (Eric 11-05: remote admin is standard), as every other act signed
/// with the owner's key here.
pub(crate) fn routes() -> Router<ChatState> {
    Router::new()
        .route("/v1/self/emergency-shutdown/compose", axum::routing::post(stop))
        .route("/v1/self/emergency-shutdown/resume/compose", axum::routing::post(resume))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    /// The agent's vector (cirisagent, 2026-12-04).
    #[test]
    fn the_signed_bytes_are_the_agents() {
        let c = Command {
            command_id: "cmd-0001".into(),
            command_type: SHUTDOWN_NOW.into(),
            expires_at: None,
            issued_at: "2026-12-04T12:00:00Z".into(),
            reason: "test".into(),
            signer_key_id: "urn:ietf:params:oauth:ckt:sha-256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
            target_agent_id: None,
        };
        assert_eq!(
            hex::encode(Sha256::digest(c.signed_bytes())),
            "7cf307a688ef3f1233ba0ced3065342d02e3c77f9432b557f5020946a03daaa5"
        );
    }

    /// The agent's RESUME vectors (cirisagent, 2026-12-04): bare and full.
    #[test]
    fn the_resume_bytes_are_the_agents() {
        let mut c = Command {
            command_id: "resume-vector-0001".into(),
            command_type: RESUME.into(),
            expires_at: None,
            issued_at: "2026-12-05T00:00:00Z".into(),
            reason: "owner resumes the agent".into(),
            signer_key_id: "urn:ietf:params:oauth:ckt:sha-256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
            target_agent_id: None,
        };
        assert_eq!(c.signed_bytes().len(), 266);
        assert_eq!(
            hex::encode(Sha256::digest(c.signed_bytes())),
            "3a0692f183913d1859a57d0038e4b8b533fed4251e0b808ec11a2ceb83cc7d83"
        );
        c.expires_at = Some("2026-12-05T00:05:00Z".into());
        c.target_agent_id = Some("datum".into());
        assert_eq!(c.signed_bytes().len(), 287);
        assert_eq!(
            hex::encode(Sha256::digest(c.signed_bytes())),
            "ec9cd43948b2999a7f9bd16847e58e481e9d16df389047ca6d1f7dad92fe4199"
        );
    }
}
