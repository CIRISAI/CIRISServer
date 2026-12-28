//! The node's own trace store (0.6 rev 15, persist 62.0.2).
//!
//! - **Local** (every captured trace): `Engine::keep_trace_local` keeps the
//!   trace as the agent emitted it, unscrubbed, with no signed row; it never
//!   crosses to a peer. Read back from its `trace_events` rows
//!   ([`list_local`], [`read_local`]).
//! - **Shared** (only a trace re-stamped for federation sharing): persist's
//!   `seal_trace_row` (scrub at the level, the agent signs) through the batch
//!   door ([`persist_batch`]; [`super::share`]), read back as the rows an
//!   agent signed and their blobs' exact bytes ([`list_shared`],
//!   [`read_shared`]).

use std::sync::Arc;

use ciris_persist::federation::{BlobBody, BlobStorage as _};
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
    /// The sealed trace was kept on this node (the local path).
    KeptLocal { trace_id: String, kept: Kept, shared: super::share::Shared },
}

/// The local path in one call (the Rust twin of the Python `LensClient`):
/// assemble; on `ACTION_RESULT` tee the trace as emitted (0.5's
/// `local_copy_dir`), refuse a mock-LLM trace after the tee, and keep it
/// through persist's local door ([`keep_local`]): no scrub, no signed row.
///
/// # Errors
/// [`SealError`] with persist's token, or [`seal::REFUSAL_MOCK_LLM`].
pub async fn capture_and_store(
    engine: &Arc<Engine>,
    capture: &TraceCapture,
    tee_dir: Option<&std::path::Path>,
    ev: InboundEvent,
) -> Result<Outcome, SealError> {
    let (trace_id, trace) = match capture.prepare(ev) {
        Prepared::Opened => return Ok(Outcome::Opened),
        Prepared::Appended => return Ok(Outcome::Appended),
        Prepared::Rejected { raw } => return Ok(Outcome::Rejected { raw }),
        Prepared::ConsentBlocked { reason } => return Ok(Outcome::ConsentBlocked { reason }),
        Prepared::Ready { trace_id, trace, .. } => (trace_id, trace),
    };
    if let Some(dir) = tee_dir {
        seal::tee(dir, &capture.next_tee_name_in(dir), &serde_json::to_vec(&trace).unwrap_or_default());
    }
    if seal::has_mock_llm_call(&trace) {
        return Err(SealError {
            kind: seal::REFUSAL_MOCK_LLM.into(),
            detail: format!("trace {trace_id} carries a mock-LLM call: not stored (CIRISAgent#1244)"),
        });
    }
    let kept = keep_local(engine, &trace).await?;
    let consent_ts = capture.config.consent_timestamp.clone().unwrap_or_default();
    let shared = super::share::share_if_consented(engine, &trace, &consent_ts).await;
    Ok(Outcome::KeptLocal { trace_id, kept, shared })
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
pub async fn list_shared(engine: &Engine, agent: &str) -> Result<Vec<TraceRow>, ReadError> {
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
pub async fn read_shared(
    engine: &Engine,
    agent: &str,
    trace_id: &str,
) -> Result<Option<(TraceRow, Option<Vec<u8>>)>, ReadError> {
    let Some(row) = list_shared(engine, agent)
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

// ─── the LOCAL path (persist 62.0.2 `keep_trace_local`) ─────────────────────

/// What persist's local door kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Kept {
    /// `trace_events` rows newly stored (a replay stores none).
    pub events: usize,
    /// `trace_llm_calls` rows newly stored.
    pub llm_calls: usize,
}

/// **Keep this node's own trace, as the agent emitted it**
/// (`Engine::keep_trace_local`, Eric's ruling: "scrub only should happen for
/// traces re-stamped to federation level for sharing"): no scrub, no NER, no
/// signed row, never crosses to a peer. A replay stores nothing. Only a
/// `federation`-scope trace is kept: any other scope is refused
/// `trace_local_scope_unsupported` (the flat token is the refusal's kind).
///
/// # Errors
/// persist's refusal by token (`trace_local_scope_unsupported`, a schema
/// kind for a trace that does not parse or meet its declared format, the
/// store's).
pub async fn keep_local(engine: &Engine, trace: &Value) -> Result<Kept, SealError> {
    let k = engine.keep_trace_local(trace).await?;
    Ok(Kept {
        events: k.events,
        llm_calls: k.llm_calls,
    })
}

/// One trace kept on this node, read back from its `trace_events` rows.
#[derive(Debug, Clone, PartialEq)]
pub struct LocalTrace {
    pub trace_id: String,
    pub thought_id: String,
    pub task_id: Option<String>,
    pub agent_id_hash: String,
    pub trace_level: String,
    pub trace_schema_version: String,
    /// `{event_type, attempt_index, timestamp, data}` per component, in the
    /// order the trace carried them; `data` is the component's `data` as
    /// stored (persist keeps it verbatim on the local path).
    pub components: Vec<Value>,
    /// The newest component timestamp (RFC 3339).
    pub completed_at: String,
}

impl LocalTrace {
    #[must_use]
    pub fn summary_json(&self) -> Value {
        json!({
            "trace_id": self.trace_id,
            "thought_id": self.thought_id,
            "task_id": self.task_id,
            "agent_id_hash": self.agent_id_hash,
            "trace_level": self.trace_level,
            "trace_schema_version": self.trace_schema_version,
            "component_count": self.components.len(),
            "completed_at": self.completed_at,
        })
    }

    #[must_use]
    pub fn to_json(&self) -> Value {
        let mut v = self.summary_json();
        v["components"] = Value::Array(self.components.clone());
        v
    }
}

/// Every `trace_events` row this node keeps (optionally of one
/// `agent_id_hash`), in store order.
async fn event_rows(engine: &Engine, agent_id_hash: Option<&str>) -> Result<Vec<Value>, ReadError> {
    use ciris_persist::engine::BackendDispatch;
    use ciris_persist::store::Backend as _;
    const PAGE: i64 = 500;
    let mut after = 0i64;
    let mut out = Vec::new();
    loop {
        let page = match engine.backend() {
            #[cfg(target_os = "linux")]
            BackendDispatch::Postgres(b) => b.fetch_trace_events_page(after, PAGE, agent_id_hash).await,
            BackendDispatch::Sqlite(b) => b.fetch_trace_events_page(after, PAGE, agent_id_hash).await,
        }
        .map_err(|e| ReadError(format!("trace events read: {e}")))?;
        let n = page.len();
        for (id, row) in page {
            after = after.max(id);
            out.push(serde_json::to_value(&row).map_err(|e| ReadError(format!("trace event row: {e}")))?);
        }
        if n < usize::try_from(PAGE).unwrap_or(500) {
            break;
        }
    }
    Ok(out)
}

fn text(v: &Value, k: &str) -> String {
    v.get(k).and_then(Value::as_str).unwrap_or_default().to_owned()
}

/// The event rows grouped into traces, in first-seen order.
fn group(rows: Vec<Value>) -> Vec<LocalTrace> {
    let mut out: Vec<LocalTrace> = Vec::new();
    for r in rows {
        let id = text(&r, "trace_id");
        let ts = text(&r, "ts");
        let component = json!({
            "event_type": r.get("event_type").cloned().unwrap_or(Value::Null),
            "attempt_index": r.get("attempt_index").cloned().unwrap_or(Value::Null),
            "timestamp": ts,
            "data": r.get("payload").cloned().unwrap_or(Value::Null),
        });
        if let Some(t) = out.iter_mut().find(|t| t.trace_id == id) {
            // A trace both kept and shared is written to the event rows by
            // each write (agent 12-05: 24 components for 12 sealed). One
            // component per (event type, attempt, instant): the first row
            // read, which is the kept copy.
            let same = |c: &Value| {
                c.get("event_type") == component.get("event_type")
                    && c.get("attempt_index") == component.get("attempt_index")
                    && c.get("timestamp") == component.get("timestamp")
            };
            if t.components.iter().any(same) {
                continue;
            }
            if ts > t.completed_at {
                t.completed_at.clone_from(&ts);
            }
            t.components.push(component);
            continue;
        }
        out.push(LocalTrace {
            trace_id: id,
            thought_id: text(&r, "thought_id"),
            task_id: r.get("task_id").and_then(Value::as_str).map(str::to_owned),
            agent_id_hash: text(&r, "agent_id_hash"),
            trace_level: r
                .get("trace_level")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            trace_schema_version: text(&r, "schema_version"),
            components: vec![component],
            completed_at: ts,
        });
    }
    out
}

/// Every trace kept on this node (of one `agent_id_hash`, when given),
/// newest first.
///
/// # Errors
/// The store read.
pub async fn list_local(engine: &Engine, agent_id_hash: Option<&str>) -> Result<Vec<LocalTrace>, ReadError> {
    let mut traces = group(event_rows(engine, agent_id_hash).await?);
    traces.sort_by(|a, b| b.completed_at.cmp(&a.completed_at).then(a.trace_id.cmp(&b.trace_id)));
    Ok(traces)
}

/// One trace kept on this node, by `trace_id`.
///
/// # Errors
/// The store read.
pub async fn read_local(engine: &Engine, trace_id: &str) -> Result<Option<LocalTrace>, ReadError> {
    Ok(group(event_rows(engine, None).await?)
        .into_iter()
        .find(|t| t.trace_id == trace_id))
}

#[cfg(test)]
mod group_tests {
    use super::*;

    #[test]
    fn a_trace_kept_and_shared_reads_once() {
        let row = |ty: &str, attempt: u64, ts: &str| {
            json!({ "trace_id": "t1", "thought_id": "th", "agent_id_hash": "a", "trace_level": "generic",
                    "schema_version": "4.0.0", "event_type": ty, "attempt_index": attempt, "ts": ts, "payload": {} })
        };
        let kept = vec![row("THOUGHT_START", 0, "1"), row("LLM_CALL", 0, "2"), row("LLM_CALL", 1, "3"), row("ACTION_RESULT", 0, "4")];
        let mut both = kept.clone();
        both.extend(kept.clone());
        let once = group(kept);
        let twice = group(both);
        assert_eq!(once.len(), 1);
        assert_eq!(twice.len(), 1);
        assert_eq!(once[0].components.len(), 4);
        assert_eq!(twice[0].components, once[0].components, "the second write adds no component");
    }
}
