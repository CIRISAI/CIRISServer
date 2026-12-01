//! The node's own trace store: in through persist's batch door, out as the
//! rows an agent signed and their blobs' exact bytes.

use std::sync::Arc;

use ciris_persist::federation::{BlobBody, BlobStorage as _, FederationDirectory as _};
use ciris_persist::Engine;
use serde_json::{json, Value};

use super::capture::{InboundEvent, Prepared, TraceCapture};
use super::seal::{self, SealError};

/// The header family a trace row is held under (`trace:.form:.version`).
pub use ciris_persist::ingest::TRACE_FAMILY_ID;

/// What persist's door said about one stored trace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stored {
    pub trace_events_inserted: usize,
    pub signatures_verified: usize,
}

/// One trace row this node holds, read from its `trace:complete:v1` statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceRow {
    pub trace_id: String,
    /// The signer (`iss`, the agent's identity-ref).
    pub agent: String,
    /// `completed_at`, POSIX ms.
    pub asserted_at_ms: u64,
    /// SHA-256 of the blob's bytes as stored (lowercase hex).
    pub blob_sha256: String,
    pub byte_len: u64,
    pub component_count: u64,
    pub cohort_scope: String,
}

impl TraceRow {
    #[must_use]
    pub fn to_json(&self) -> Value {
        json!({
            "trace_id": self.trace_id,
            "agent": self.agent,
            "asserted_at_ms": self.asserted_at_ms,
            "blob_sha256": self.blob_sha256,
            "byte_len": self.byte_len,
            "component_count": self.component_count,
            "cohort_scope": self.cohort_scope,
        })
    }
}

/// Hand a sealed batch to persist's door (`Engine::receive_and_persist`, full
/// verify). The scrubber persist's batch door takes scrubs the publishable
/// COPY only (v33 #705); the blob was already scrubbed at seal, so the
/// pass-through scrubber is the honest one here.
///
/// # Errors
/// persist's refusal by token (`schema_unsupported_version`,
/// `trace_signer_not_agent`, `schema_unsupported_trace_format`, ...).
pub async fn persist_batch(engine: &Engine, batch: &[u8]) -> Result<Stored, SealError> {
    let summary = engine
        .receive_and_persist(batch, &ciris_persist::scrub::NullScrubber)
        .await?;
    Ok(Stored {
        trace_events_inserted: summary.trace_events_inserted,
        signatures_verified: summary.signatures_verified,
    })
}

/// What one `capture_event` did, end to end.
#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    Opened,
    Appended,
    Rejected { raw: String },
    ConsentBlocked { reason: &'static str },
    SealedAndPersisted { trace_id: String, stored: Stored },
}

/// The local path in one call (the Rust twin of the Python `LensClient`):
/// assemble; on `ACTION_RESULT` seal under the engine's own composite key
/// (on an agent install, the agent's key), refuse a mock-LLM trace after the
/// tee, and store through persist's door.
///
/// # Errors
/// [`SealError`] with persist's token, or [`seal::REFUSAL_MOCK_LLM`].
pub async fn capture_and_store(
    engine: &Arc<Engine>,
    capture: &TraceCapture,
    tee_dir: Option<&std::path::Path>,
    ev: InboundEvent,
) -> Result<Outcome, SealError> {
    let (trace_id, trace, level, consent) = match capture.prepare(ev) {
        Prepared::Opened => return Ok(Outcome::Opened),
        Prepared::Appended => return Ok(Outcome::Appended),
        Prepared::Rejected { raw } => return Ok(Outcome::Rejected { raw }),
        Prepared::ConsentBlocked { reason } => return Ok(Outcome::ConsentBlocked { reason }),
        Prepared::Ready {
            trace_id,
            trace,
            level,
            consent_timestamp,
        } => (trace_id, trace, level, consent_timestamp),
    };
    let signer = engine
        .composite_signer("ciris_server.traces")
        .map_err(|e| SealError {
            kind: e.kind().to_owned(),
            detail: e.to_string(),
        })?;
    let sealed = seal::seal(signer, &trace, level).await?;
    let batch = seal::batch_bytes(
        &sealed,
        level,
        &consent,
        &capture.config.trace_schema_version,
        &chrono::Utc::now().to_rfc3339(),
    );
    if let Some(dir) = tee_dir {
        seal::tee(dir, &trace_id, &batch);
    }
    if seal::has_mock_llm_call(&trace) {
        return Err(SealError {
            kind: seal::REFUSAL_MOCK_LLM.into(),
            detail: format!("trace {trace_id} carries a mock-LLM call: not stored (CIRISAgent#1244)"),
        });
    }
    let stored = persist_batch(engine, &batch).await?;
    Ok(Outcome::SealedAndPersisted { trace_id, stored })
}

/// A store read failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadError(pub String);

impl std::fmt::Display for ReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ReadError {}

fn row_of(statement: &[u8]) -> Option<TraceRow> {
    let row = ciris_persist::ask::rows::decode_statement(statement).ok()?;
    let p = &row.payload;
    let text = |m: &str| p.get_text(m).and_then(|v| v.as_text()).map(str::to_owned);
    if text("dimension").as_deref() != Some(ciris_persist::ingest::TRACE_COMPLETE_DIMENSION) {
        return None;
    }
    let manifest = p.get_text("manifest")?;
    let m_text = |m: &str| manifest.get_text(m).and_then(|v| v.as_text()).map(str::to_owned);
    let m_uint = |m: &str| manifest.get_text(m).and_then(|v| v.as_u64());
    let hash = m_text("content_hash")?;
    let blob_sha256 = hash.strip_prefix("sha256:")?.to_owned();
    Some(TraceRow {
        trace_id: text("trace_id")?,
        agent: row.iss.clone(),
        asserted_at_ms: p.get_text("asserted_at").and_then(|v| v.as_u64())?,
        blob_sha256,
        byte_len: m_uint("byte_len").unwrap_or(0),
        component_count: m_uint("component_count").unwrap_or(0),
        cohort_scope: text("cohort_scope").unwrap_or_else(|| "federation".into()),
    })
}

/// Every trace row held whose subject is `agent` (a trace is self-emitted:
/// `sub` = `iss` = the agent), newest first.
///
/// # Errors
/// The directory read.
pub async fn list_traces(engine: &Engine, agent: &str) -> Result<Vec<TraceRow>, ReadError> {
    let held = engine
        .federation_directory()
        .edition2_statements_about(TRACE_FAMILY_ID, agent)
        .await
        .map_err(|e| ReadError(format!("edition2_statements_about({TRACE_FAMILY_ID}): {e}")))?;
    let mut rows: Vec<TraceRow> = held.iter().filter_map(|s| row_of(s)).collect();
    rows.sort_by(|a, b| b.asserted_at_ms.cmp(&a.asserted_at_ms).then(a.trace_id.cmp(&b.trace_id)));
    rows.dedup_by(|a, b| a.trace_id == b.trace_id && a.blob_sha256 == b.blob_sha256);
    Ok(rows)
}

/// The blob bytes stored under `sha256`, exactly as held.
///
/// # Errors
/// A blob-plane read failure; an external (not inline) body.
pub async fn blob_bytes(engine: &Engine, sha256: &[u8; 32]) -> Result<Option<Vec<u8>>, ReadError> {
    use ciris_persist::engine::BackendDispatch;
    let body = match engine.backend() {
        #[cfg(target_os = "linux")]
        BackendDispatch::Postgres(b) => b.get_blob(sha256).await,
        BackendDispatch::Sqlite(b) => b.get_blob(sha256).await,
    }
    .map_err(|e| ReadError(format!("trace blob read: {e}")))?;
    match body {
        None => Ok(None),
        Some(BlobBody::Inline(bytes)) => Ok(Some(bytes)),
        Some(_) => Err(ReadError("trace blob is held by reference, not inline".into())),
    }
}

/// One trace `agent` signed, by `trace_id`: its row and its blob's bytes as
/// stored (`None` when no such row is held; the bytes `None` when the row is
/// held but its blob is not).
///
/// # Errors
/// The reads.
pub async fn read_trace(
    engine: &Engine,
    agent: &str,
    trace_id: &str,
) -> Result<Option<(TraceRow, Option<Vec<u8>>)>, ReadError> {
    let Some(row) = list_traces(engine, agent)
        .await?
        .into_iter()
        .find(|r| r.trace_id == trace_id)
    else {
        return Ok(None);
    };
    let digest: [u8; 32] = hex::decode(&row.blob_sha256)
        .ok()
        .and_then(|d| d.try_into().ok())
        .ok_or_else(|| ReadError(format!("row names a malformed digest {}", row.blob_sha256)))?;
    let bytes = blob_bytes(engine, &digest).await?;
    Ok(Some((row, bytes)))
}
