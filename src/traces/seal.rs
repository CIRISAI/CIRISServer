//! Seal a captured trace on persist's own producer, and wrap it for
//! persist's batch door.
//!
//! `ciris_persist::ingest::seal_trace_row` is the whole seal: persist's
//! scrubber at the trace's level (generic: pass-through; detailed: the regex
//! sweep over every string; full_traces: refused without a NER model,
//! `scrub_ner_not_configured`), the JCS of the scrubbed trace with no signature
//! member (the blob), and the `trace:complete:v1` row over that blob signed
//! once by the composite key given. The server adds nothing of its own to the
//! bytes.
//!
//! A trace with a `self` / `family` cohort is sealed at rest through
//! `Engine::seal_trace_as`, which persist v62.0 refuses
//! (`trace_sealing_unsupported`). The local path therefore stores at the
//! default (`federation`) cohort, as 0.5 did.

use base64::Engine as _;
use serde_json::{json, Value};

pub use ciris_persist::ingest::SealedTrace;

/// The model name the agent's mock LLM reports (0.5 `ingest_guard`).
pub const MOCK_LLM_MODEL: &str = "mock-model";

/// The refusal a mock-LLM trace gets at capture: never stored, scored or
/// replicated (CIRISAgent#1244, CIRISServer#766). The local tee, if any, holds
/// the only copy.
pub const REFUSAL_MOCK_LLM: &str = "trace_mock_llm_refused";

/// The `run_kind` the agent stamps on every component of a mock run.
pub const MOCK_RUN_KIND: &str = "mock";

/// Is this a mock run? Two locks, either one refuses: an `LLM_CALL`
/// component whose `data.model` is exactly [`MOCK_LLM_MODEL`], or ANY
/// component whose `data.run_kind` is [`MOCK_RUN_KIND`] (the agent's 3.0
/// stamp, which also covers a mock run that made no LLM call).
#[must_use]
pub fn has_mock_llm_call(trace: &Value) -> bool {
    trace
        .get("components")
        .and_then(Value::as_array)
        .is_some_and(|cs| {
            cs.iter().any(|c| {
                let data = c.get("data");
                let model_lock = c.get("event_type").and_then(Value::as_str) == Some("LLM_CALL")
                    && data.and_then(|d| d.get("model")).and_then(Value::as_str) == Some(MOCK_LLM_MODEL);
                let run_kind_lock =
                    data.and_then(|d| d.get("run_kind")).and_then(Value::as_str) == Some(MOCK_RUN_KIND);
                model_lock || run_kind_lock
            })
        })
}

/// Why a seal failed: persist's refusal token and its detail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealError {
    pub kind: String,
    pub detail: String,
}

impl std::fmt::Display for SealError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.kind, self.detail)
    }
}

impl std::error::Error for SealError {}

impl From<ciris_persist::ingest::IngestError> for SealError {
    fn from(e: ciris_persist::ingest::IngestError) -> Self {
        Self {
            kind: e.kind().to_owned(),
            detail: e.to_string(),
        }
    }
}

/// Seal `trace` (persist `CompleteTrace` JSON) at `level` under `signer`,
/// with persist's producer.
///
/// # Errors
/// persist's refusals by token: `trace_statement_invalid` (a level the trace
/// does not state), the scrubber's (`scrub_ner_not_configured`,
/// `scrub_year_residue`, ...), `trace_blob_seal_mismatch` (a self / family
/// cohort), a schema error for JSON that is no `CompleteTrace`, a sign error.
pub async fn seal(
    signer: &ciris_persist::signing::LocalSigner,
    trace: &Value,
    level: &str,
) -> Result<SealedTrace, SealError> {
    seal_naming_owner(signer, trace, level, &ciris_persist::ask::seats::OwnerHeads::default()).await
}

/// [`seal`], with the trace row naming the agent's live owner bindings
/// (persist 62.0.5, CC ruling T1): the newest in `refs.head`, the rest in
/// `refs.further_heads`. A row sealed with no heads names no owner, and the
/// people count reads it for no one. The heads come from
/// `Engine::trace_owner_heads(agent)`.
///
/// # Errors
/// As [`seal`].
pub async fn seal_naming_owner(
    signer: &ciris_persist::signing::LocalSigner,
    trace: &Value,
    level: &str,
    heads: &ciris_persist::ask::seats::OwnerHeads,
) -> Result<SealedTrace, SealError> {
    let lvl = ciris_persist::schema::TraceLevel::from_wire_str(level).ok_or_else(|| SealError {
        kind: "schema_unknown_trace_level".into(),
        detail: format!("trace_level {level:?} is not generic | detailed | full_traces"),
    })?;
    Ok(ciris_persist::ingest::seal_trace_row(signer, trace, lvl, heads).await?)
}

/// The batch persist's door reads: one `complete_trace` event carrying the
/// row's `statement` and the blob's exact bytes (`trace_blob`), both standard
/// base64, no inline trace.
#[must_use]
pub fn batch_bytes(
    sealed: &SealedTrace,
    level: &str,
    consent_timestamp: &str,
    trace_schema_version: &str,
    batch_timestamp: &str,
) -> Vec<u8> {
    let b64 = base64::engine::general_purpose::STANDARD;
    let batch = json!({
        "events": [{
            "event_type": "complete_trace",
            "trace_level": level,
            "statement": b64.encode(&sealed.statement),
            "trace_blob": b64.encode(&sealed.trace_blob),
        }],
        "batch_timestamp": batch_timestamp,
        "consent_timestamp": consent_timestamp,
        "trace_level": level,
        "trace_schema_version": trace_schema_version,
    });
    serde_json::to_vec(&batch).expect("a JSON value serializes")
}

/// Best-effort copy of one emitted trace into `dir/<file_name>` (the
/// `local_copy_dir` tee; [`super::capture::TraceCapture::next_tee_name`] names
/// it `trace-<seq:08>.json`). Never fails the capture.
pub fn tee(dir: &std::path::Path, file_name: &str, bytes: &[u8]) {
    if let Err(e) = std::fs::create_dir_all(dir).and_then(|()| std::fs::write(dir.join(file_name), bytes)) {
        tracing::warn!(error = %e, dir = %dir.display(), "trace tee write failed (best effort)");
    }
}
