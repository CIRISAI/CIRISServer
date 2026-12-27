//! **The one refusal shape of the auth surface** (CIRISServer#389).
//!
//! Every refusal a client can see carries a stable `reason_id` beside the
//! English `error`, and every refusal leaves a node-side log line. Those two
//! properties lived apart: some arms had a typed id and no log, most had a log
//! and no id, and six arms (self-login) had neither — a signed request could be
//! refused with a bare string and NOTHING in the node's log to say the request
//! ever arrived. That is what cost CIRISAgent the #1028 adoption: a 401 whose
//! two possible causes have opposite fixes, and no way to tell which.
//!
//! [`refuse`] binds the id and the log in ONE place, so an arm cannot gain a
//! `reason_id` without gaining the log line, or vice versa. Sites that want
//! structured fields (a `wa_id`, a provider, a scanned-count) emit their own
//! `tracing` event FIRST and then call this — the pattern the oauth login
//! guard already uses. The body shape is the auth surface's `{error,
//! reason_id}` — deliberately NOT admin_ops' envelope; two surfaces, two
//! contracts, and clients bind localization keys against this one.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

/// Refuse with `{error, reason_id}` and log the refusal at INFO.
///
/// `reason_id` is the client's localization key (nested-dotted, e.g.
/// `auth.login.invalid_credentials`); `msg` is the English fallback a client
/// renders when its bundle lacks the id. The log line carries the id so an
/// operator greps ONE token to find every occurrence of a refusal class.
/// [`refuse`] with extra members beside `error` and `reason_id` — for the typed
/// NOT-YET answers (202) that carry what the client needs to wait well:
/// `converges_on_its_own`, the id being fetched, and so on. The localization
/// guard scrapes this name exactly as it scrapes `refuse`, so the id is still
/// counted as emitted.
pub fn refuse_with(
    code: StatusCode,
    reason_id: &'static str,
    msg: impl Into<String>,
    extra: serde_json::Value,
) -> Response {
    let msg = msg.into();
    log_answer(code, reason_id, &msg);
    let mut body = json!({ "error": msg, "reason_id": reason_id });
    if let (Some(dst), Some(src)) = (body.as_object_mut(), extra.as_object()) {
        for (k, v) in src {
            dst.entry(k.clone()).or_insert_with(|| v.clone());
        }
    }
    (code, Json(body)).into_response()
}

/// **The owner gate's four refusals**, for every route that asks for the
/// owner's session (0.7.9; CIRISServer#1053, #1058). Five copies of the gate
/// answered `{error}` alone, so an app could only show their English.
pub mod owner_gate {
    use super::{refuse, Response, StatusCode};

    /// No session was sent.
    #[must_use]
    pub fn missing_bearer() -> Response {
        refuse(StatusCode::UNAUTHORIZED, "auth.owner_gate.missing_bearer", "You are not signed in. Sign in as this device's owner, then try again.")
    }

    /// The session is unknown here, or over.
    #[must_use]
    pub fn invalid_session() -> Response {
        refuse(StatusCode::UNAUTHORIZED, "auth.owner_gate.invalid_session", "Your session is no longer valid. Sign in again to continue.")
    }

    /// Somebody's session, and not the owner's. `why`: what the route is.
    #[must_use]
    pub fn not_owner(why: &str) -> Response {
        refuse(StatusCode::FORBIDDEN, "auth.owner_gate.not_owner", why)
    }

    /// The sessions could not be read.
    #[must_use]
    pub fn store_unavailable(e: impl std::fmt::Display) -> Response {
        refuse(StatusCode::SERVICE_UNAVAILABLE, "auth.owner_gate.store_unavailable", format!("session store: {e}"))
    }
}

/// 0.6 rev 18: [`refuse`] whose `error` is the fixed English the client's
/// en.json carries for `reason_id` (`text`, a literal beside the id so the
/// localization guard reads the pair), with the run-time cause in `detail`
/// and the log line. A computed `error` cannot be localized or compared.
pub fn refuse_detail(
    code: StatusCode,
    reason_id: &'static str,
    text: &'static str,
    detail: impl std::fmt::Display,
) -> Response {
    let detail = detail.to_string();
    log_answer(code, reason_id, &format!("{text} ({detail})"));
    (code, Json(json!({ "error": text, "reason_id": reason_id, "detail": detail }))).into_response()
}

pub fn refuse(code: StatusCode, reason_id: &'static str, msg: impl Into<String>) -> Response {
    let msg = msg.into();
    log_answer(code, reason_id, &msg);
    (code, Json(json!({ "error": msg, "reason_id": reason_id }))).into_response()
}

/// What kind of answer a status is, for the log line (#780). A 2xx built
/// through these helpers is a typed NOT-YET (`contacts.awaiting_key_body`,
/// `contacts.awaiting_consent`, …) — logging it as "auth refused" made operators
/// and the agent read a pending state as a failure.
pub fn answer_class(code: StatusCode) -> &'static str {
    if code.is_success() {
        "pending"
    } else if code.is_server_error() {
        "unavailable"
    } else {
        "refused"
    }
}

fn log_answer(code: StatusCode, reason_id: &'static str, msg: &str) {
    let class = answer_class(code);
    let status = code.as_u16();
    if code.is_server_error() {
        tracing::warn!(reason_id, status, class, "{class}: {msg}");
    } else {
        tracing::info!(reason_id, status, class, "{class}: {msg}");
    }
}

#[cfg(test)]
mod answer_class_tests {
    use super::*;

    #[test]
    fn a_pending_answer_is_never_logged_as_a_refusal() {
        assert_eq!(answer_class(StatusCode::ACCEPTED), "pending");
        assert_eq!(answer_class(StatusCode::OK), "pending");
        assert_eq!(answer_class(StatusCode::FORBIDDEN), "refused");
        assert_eq!(answer_class(StatusCode::NOT_FOUND), "refused");
        assert_eq!(answer_class(StatusCode::CONFLICT), "refused");
        assert_eq!(answer_class(StatusCode::SERVICE_UNAVAILABLE), "unavailable");
    }
}
