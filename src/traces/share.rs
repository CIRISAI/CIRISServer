//! The SHARE path (0.6 rev 15): a trace re-stamped to federation level for
//! sharing. Only here is a trace scrubbed: persist's `seal_trace_row` scrubs
//! it at its level, takes the JCS of the scrubbed copy as the blob, and the
//! agent's key signs the `trace:complete:v1` row over it (Eric's ruling:
//! "scrub only should happen for traces re-stamped to federation level for
//! sharing"). The row and blob then go through persist's batch door, where
//! the row is a federation-tier statement edge may replicate.
//!
//! 0.6 has no share trigger: nothing in the server calls [`share`]. The
//! local path ([`super::store::keep_local`]) is what every captured trace
//! takes. When a share trigger lands (an owner's or agent's act naming the
//! trace), it calls [`share`] with the kept trace.

use serde_json::Value;

use super::seal::{self, SealError, SealedTrace};
use super::store::{self, Stored};

fn level_of(trace: &Value) -> Result<&str, SealError> {
    trace
        .get("trace_level")
        .and_then(Value::as_str)
        .ok_or_else(|| SealError {
            kind: "trace_statement_invalid".into(),
            detail: "the trace states no trace_level".into(),
        })
}

/// Seal `trace` for sharing under `signer` (the agent's composite key):
/// scrubbed at the trace's own level, signed. No store.
///
/// # Errors
/// persist's refusals by token ([`seal::seal`]).
pub async fn seal_for_sharing(
    signer: &ciris_persist::signing::LocalSigner,
    trace: &Value,
) -> Result<SealedTrace, SealError> {
    seal::seal(signer, trace, level_of(trace)?).await
}

/// **Share `trace`**: seal it for sharing under the open engine's key (on an
/// agent install, the agent's) and put the row and blob through persist's
/// batch door. `consent_timestamp` is the batch's.
///
/// # Errors
/// persist's refusals by token: the seal's, and the door's
/// (`trace_signer_not_agent`, `schema_unsupported_version`, ...).
pub async fn share(
    engine: &ciris_persist::Engine,
    trace: &Value,
    consent_timestamp: &str,
) -> Result<Stored, SealError> {
    let level = level_of(trace)?;
    let signer = engine
        .composite_signer("ciris_server.traces.share")
        .map_err(|e| SealError {
            kind: e.kind().to_owned(),
            detail: e.to_string(),
        })?;
    let sealed = seal::seal(signer, trace, level).await?;
    let stamp = trace
        .get("trace_schema_version")
        .and_then(Value::as_str)
        .unwrap_or_else(|| super::trace_schema_version());
    let batch = seal::batch_bytes(&sealed, level, consent_timestamp, stamp, &chrono::Utc::now().to_rfc3339());
    store::persist_batch(engine, &batch).await
}
