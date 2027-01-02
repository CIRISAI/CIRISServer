//! What a service says no with.
//!
//! Services say it in many ways, and what helps differs: to wait, to ask
//! another model, to tell the owner. The service's sentence is read to tell
//! these apart and is repeated nowhere. It can hold what was asked, and with one
//! service a part of the key. What goes on is the status and the service's own
//! code words.

use std::time::Duration;

use ciris_units::{reason, Refusal, Whose};
use serde_json::Value;

use crate::units::http::Reply;

/// The refusal in `reply`.
pub(super) fn refusal(reply: &Reply) -> Refusal {
    // A proxy on the way answers in HTML.
    let words = || Value::String(String::from_utf8_lossy(&reply.body).into_owned());
    of(reply.status, &serde_json::from_slice(&reply.body).unwrap_or_else(|_| words()), reply.retry_after)
}

/// The refusal in `body`, which came with `status`.
pub(super) fn of(status: u16, body: &Value, retry_after: Option<Duration>) -> Refusal {
    // Google puts its error into a list.
    let body = body.get(0).unwrap_or(body);
    let error = body.get("error").unwrap_or(body);
    // Where an error comes in an answer of 200, it names the status it means.
    let status = match (status, error.get("code").and_then(Value::as_u64)) {
        (200..=299, Some(told @ 400..=599)) => u16::try_from(told).unwrap_or(status),
        _ => status,
    };
    let limit = error.pointer("/metadata/limit_source").and_then(Value::as_str).unwrap_or_default();
    let all = error.to_string().to_lowercase();
    let says = |any: &[&str]| any.iter().any(|w| all.contains(w));
    let (whose, reason, text) = match status {
        // "Branch on limit_source and never on the text" (OpenRouter).
        _ if limit == "openrouter_in_flight_budget" => (
            Whose::Unreachable,
            reason::IN_FLIGHT_BUDGET,
            "The requests under way use up what this account may spend at once. It frees itself.",
        ),
        _ if limit == "openrouter_credits" && says(&["weight_exceeds_budget"]) => {
            (Whose::Service, reason::SPENDING_LIMIT, "This one request costs more than the account may spend at once.")
        }
        // Before the model: its sentence names that as well.
        400..=499 if says(&["data policy", "guardrail restrictions", "no allowed providers"]) => (
            Whose::Service,
            reason::POLICY_BLOCKED,
            "Nobody who serves this model keeps to your data policy or your rules there. Change them, or choose another model.",
        ),
        402 => spent(),
        _ if limit == "openrouter_key_limit" || limit.starts_with("openrouter_") && limit.ends_with("_budget") => spent(),
        // OpenAI says 429 to an empty account, and Claude's API 400.
        400..=499 if says(&["insufficient_quota", "billing_hard_limit", "credit balance is too low"]) => spent(),
        403 if says(&["flagged_input", "moderation"]) => filtered(),
        401 | 403 => no_key(),
        // Google says 400 to it.
        400 if says(&["api key not valid", "pass a valid api key"]) => no_key(),
        408 => (Whose::Unreachable, reason::LATE, "The service did not answer in time."),
        425 | 429 => (Whose::Unreachable, reason::RATE_LIMITED, "The service asks for a pause."),
        400..=499 if no_such_model(status, &all) => {
            (Whose::Service, reason::NO_SUCH_MODEL, "The service has no model of that name. Choose another.")
        }
        413 => too_long(),
        400..=499 if is_too_long(&all) => too_long(),
        400..=499 if says(&["content_filter", "content policy", "content_policy", "safety"]) => filtered(),
        400..=499 => (Whose::Service, reason::REFUSED, "The service refused the request. Check the address and the model."),
        _ => (Whose::Unreachable, reason::FAULT, "The service has a fault."),
    };
    let limits = ["/metadata/limit_source", "/metadata/reason"].map(|at| error.pointer(at));
    let words: Vec<_> = ["code", "type", "status"]
        .map(|name| error.get(name))
        .into_iter()
        .chain(limits)
        .flatten()
        .filter_map(Value::as_str)
        .filter(|w| is_code_word(w))
        .collect();
    let detail = format!("HTTP {status} {}", words.join(" "));
    let retry_after = retry_after.or_else(|| (reason == reason::RATE_LIMITED).then(|| pause_in(&all)).flatten());
    Refusal {
        retry_after_ms: retry_after.and_then(|d| u64::try_from(d.as_millis()).ok()),
        ..Refusal::new(whose, reason, text).detail(detail.trim_end())
    }
}

/// A service will not answer a question like this one.
pub(super) fn filtered() -> (Whose, &'static str, &'static str) {
    (Whose::Service, reason::FILTERED, "The service will not answer this.")
}

fn no_key() -> (Whose, &'static str, &'static str) {
    (Whose::Service, reason::KEY_REFUSED, "The service does not accept the key. Check it.")
}

fn spent() -> (Whose, &'static str, &'static str) {
    (Whose::Service, reason::SPENDING_LIMIT, "The account or the key has nothing left to spend.")
}

fn too_long() -> (Whose, &'static str, &'static str) {
    (Whose::Service, reason::TOO_LONG, "The question, or the answer asked for, is longer than this model takes.")
}

fn is_too_long(all: &str) -> bool {
    ["context_length", "maximum context", "context length", "token limit", "too many tokens", "input too long", "prompt is too long"]
        .iter()
        .any(|w| all.contains(w))
        || all.contains("max_tokens") && ["exceed", "less than or equal to", "must be"].iter().any(|w| all.contains(w))
}

/// A 404 that names no model is a wrong address.
fn no_such_model(status: u16, all: &str) -> bool {
    let named = [
        "model_not_available",
        "model_not_found",
        "model not found",
        "unable to access model",
        "not a valid model id",
        "unexpected model name format",
    ];
    named.iter().any(|w| all.contains(w))
        || all.contains("model") && (status == 404 || all.contains("not_found") || all.contains("does not exist"))
}

/// The pause a service asks for in its words alone: "Please try again in 1m2.5s".
fn pause_in(all: &str) -> Option<Duration> {
    const UNITS: [(&str, f64); 4] = [("ms", 0.001), ("s", 1.0), ("m", 60.0), ("h", 3600.0)];
    let mut rest = all.split_once("try again in ")?.1;
    let mut seconds = None;
    while let Some(end) = rest.find(|c: char| !c.is_ascii_digit() && c != '.') {
        let after = rest[end..].trim_start();
        let unit = UNITS.into_iter().find(|(unit, _)| after.starts_with(unit));
        let (Ok(number), Some((unit, worth))) = (rest[..end].parse::<f64>(), unit) else { break };
        *seconds.get_or_insert(0.0) += number * worth;
        rest = &after[unit.len()..];
    }
    Duration::try_from_secs_f64(seconds?).ok()
}

/// Whether `w` is a service's own word for an error and cannot be a key or a
/// sentence.
fn is_code_word(w: &str) -> bool {
    (1..=48).contains(&w.len()) && w.bytes().all(|b| b.is_ascii_alphabetic() || b == b'_')
}
