//! The partial-trace assembler (0.5 lens-core `capture/event.rs` +
//! `capture/partial.rs`, trimmed to what the local path needs).
//!
//! Component events arrive from the agent's `reasoning_event_stream` one at a
//! time. They are kept in memory keyed by `thought_id` (an in-flight trace is
//! lost on restart; [`TraceCapture::orphan_sweep`] drops stale ones). Each
//! component carries a per-`(thought_id, event_type)` `attempt_index`,
//! injected INTO `data` (the agent's wire and signed shape since 2.7.9).
//! `ACTION_RESULT` seals the trace: it is returned as persist's `CompleteTrace`
//! JSON, with `trace_id` = `thought_id` (as in 0.5).

use std::collections::HashMap;
use std::sync::Mutex;

use chrono::{DateTime, Utc};
use serde_json::{json, Map, Value};

/// The closed reasoning-event taxonomy and each event's trace component
/// (`ReasoningEventType` → `ComponentType`, lens-core 0.5). A wire string
/// outside this table is a typed rejection, never a mis-filed component.
pub const EVENTS: [(&str, &str); 15] = [
    ("THOUGHT_START", "observation"),
    ("SNAPSHOT_AND_CONTEXT", "context"),
    ("DMA_RESULTS", "rationale"),
    ("IDMA_RESULT", "rationale"),
    ("ASPDMA_RESULT", "rationale"),
    ("TSASPDMA_RESULT", "rationale"),
    ("VERB_SECOND_PASS_RESULT", "verb_second_pass"),
    ("CONSCIENCE_RESULT", "conscience"),
    ("ACTION_RESULT", "action"),
    ("LLM_CALL", "llm_call"),
    ("DEFERRAL_ROUTED", "deferral_routed"),
    ("DEFERRAL_RECEIVED", "deferral_received"),
    ("DEFERRAL_RESOLVED", "deferral_resolved"),
    ("GRATITUDE_SIGNALED", "gratitude_signaled"),
    ("CREDIT_GENERATED", "credit_generated"),
];

/// The event that seals a trace.
pub const SEALING_EVENT: &str = "ACTION_RESULT";

/// `(wire event type, component type)` for a raw event-type string, bare
/// (`THOUGHT_START`) or Python-enum qualified (`ReasoningEvent.THOUGHT_START`).
#[must_use]
pub fn parse_event(raw: &str) -> Option<(&'static str, &'static str)> {
    let bare = raw.strip_prefix("ReasoningEvent.").unwrap_or(raw);
    EVENTS.iter().copied().find(|(w, _)| *w == bare)
}

/// The three trace levels, lower-case on the wire.
pub const LEVELS: [&str; 3] = ["generic", "detailed", "full_traces"];

/// A level string as persist's wire spells it (lower case), or `None`.
#[must_use]
pub fn wire_level(level: &str) -> Option<&'static str> {
    let l = level.trim().to_ascii_lowercase();
    LEVELS.iter().copied().find(|x| *x == l)
}

/// One component event from the agent.
#[derive(Debug, Clone)]
pub struct InboundEvent {
    pub event_type: String,
    pub thought_id: String,
    pub task_id: Option<String>,
    pub agent_id_hash: String,
    /// RFC 3339.
    pub timestamp: String,
    pub trace_level: Option<String>,
    pub data: Value,
}

/// How a capture is configured (the `LensClient` constructor's arguments the
/// local path uses).
#[derive(Debug, Clone)]
pub struct CaptureConfig {
    /// The config-fallback consent: `None` → every seal is `consent_blocked`
    /// (`no_consent`), as in 0.5's cohabitation path.
    pub consent_timestamp: Option<String>,
    /// The client's level (lower case); a trace whose events state none
    /// takes it.
    pub trace_level: &'static str,
    /// The stamp ([`super::trace_schema_version`] unless the caller named a
    /// label persist admits).
    pub trace_schema_version: String,
    /// The agent's `deployment_profile`, passed through unchanged.
    pub deployment_profile: Option<Value>,
}

#[derive(Debug, Clone)]
struct Open {
    trace_id: String,
    thought_id: String,
    task_id: Option<String>,
    agent_id_hash: String,
    started_at: String,
    trace_level: Option<String>,
    components: Vec<Value>,
}

/// What one captured event did.
#[derive(Debug, Clone, PartialEq)]
pub enum Prepared {
    Opened,
    Appended,
    /// The event type is not in [`EVENTS`].
    Rejected { raw: String },
    /// Sealed, but the consent gate dropped it.
    ConsentBlocked { reason: &'static str },
    /// Sealed and stamped: `trace` is persist's `CompleteTrace` JSON, `level`
    /// its wire level, `consent_timestamp` the batch's.
    Ready {
        trace_id: String,
        trace: Value,
        level: &'static str,
        consent_timestamp: String,
    },
}

/// The in-memory assembler behind one `LensClient`.
#[derive(Debug)]
pub struct TraceCapture {
    pub config: CaptureConfig,
    active: Mutex<(HashMap<String, Open>, HashMap<(String, String), u32>)>,
    tee_seq: std::sync::atomic::AtomicU64,
}

impl TraceCapture {
    #[must_use]
    pub fn new(config: CaptureConfig) -> Self {
        Self {
            config,
            active: Mutex::new((HashMap::new(), HashMap::new())),
            tee_seq: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// The next local-copy file name for this client: `lens-batch-<seq:08>.json`
    /// (lens-core 0.5's tee naming; each client numbers its batches from 0).
    pub fn next_tee_name(&self) -> String {
        let seq = self.tee_seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        format!("lens-batch-{seq:08}.json")
    }

    /// In-flight (unsealed) traces.
    #[must_use]
    pub fn active_len(&self) -> usize {
        self.active.lock().unwrap_or_else(std::sync::PoisonError::into_inner).0.len()
    }

    /// Assemble one event. On `ACTION_RESULT` the trace leaves the active set
    /// and is returned [`Prepared::Ready`] (or `ConsentBlocked`).
    pub fn prepare(&self, ev: InboundEvent) -> Prepared {
        let Some((event_type, component_type)) = parse_event(&ev.event_type) else {
            return Prepared::Rejected { raw: ev.event_type };
        };
        let mut guard = self.active.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let (active, counters) = &mut *guard;
        let attempt_index = {
            let slot = counters
                .entry((ev.thought_id.clone(), event_type.to_owned()))
                .or_insert(0);
            let i = *slot;
            *slot += 1;
            i
        };
        let mut data = match ev.data {
            Value::Object(m) => m,
            _ => Map::new(),
        };
        data.insert("attempt_index".into(), json!(attempt_index));
        let component = json!({
            "component_type": component_type,
            "event_type": event_type,
            "timestamp": ev.timestamp,
            "data": Value::Object(data),
            "agent_id_hash": ev.agent_id_hash,
        });
        let opened = !active.contains_key(&ev.thought_id);
        let open = active.entry(ev.thought_id.clone()).or_insert_with(|| Open {
            trace_id: ev.thought_id.clone(),
            thought_id: ev.thought_id.clone(),
            task_id: ev.task_id.clone(),
            agent_id_hash: ev.agent_id_hash.clone(),
            started_at: ev.timestamp.clone(),
            trace_level: ev.trace_level.clone(),
            components: Vec::new(),
        });
        if open.task_id.is_none() {
            open.task_id = ev.task_id;
        }
        if open.trace_level.is_none() {
            open.trace_level = ev.trace_level;
        }
        open.components.push(component);
        if event_type != SEALING_EVENT {
            return if opened { Prepared::Opened } else { Prepared::Appended };
        }
        let open = active.remove(&ev.thought_id).expect("just inserted");
        counters.retain(|(t, _), _| t != &ev.thought_id);
        drop(guard);
        self.stamp(open, ev.timestamp)
    }

    fn stamp(&self, open: Open, completed_at: String) -> Prepared {
        let Some(consent_timestamp) = self.config.consent_timestamp.clone() else {
            return Prepared::ConsentBlocked { reason: "no_consent" };
        };
        let level = open
            .trace_level
            .as_deref()
            .and_then(wire_level)
            .unwrap_or(self.config.trace_level);
        let mut trace = Map::new();
        trace.insert("trace_id".into(), json!(open.trace_id));
        trace.insert("thought_id".into(), json!(open.thought_id));
        if let Some(task) = open.task_id {
            trace.insert("task_id".into(), json!(task));
        }
        trace.insert("agent_id_hash".into(), json!(open.agent_id_hash));
        trace.insert("started_at".into(), json!(open.started_at));
        trace.insert("completed_at".into(), json!(completed_at));
        trace.insert("trace_level".into(), json!(level));
        trace.insert(
            "trace_schema_version".into(),
            json!(self.config.trace_schema_version),
        );
        trace.insert("components".into(), Value::Array(open.components));
        if let Some(profile) = &self.config.deployment_profile {
            trace.insert("deployment_profile".into(), profile.clone());
        }
        Prepared::Ready {
            trace_id: open.trace_id,
            trace: Value::Object(trace),
            level,
            consent_timestamp,
        }
    }

    /// Drop in-flight traces whose `started_at` is more than `max_age_secs`
    /// before `now` (or does not parse). Returns how many.
    pub fn orphan_sweep(&self, now: DateTime<Utc>, max_age_secs: u64) -> usize {
        let max = i64::try_from(max_age_secs).unwrap_or(i64::MAX);
        let mut guard = self.active.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let (active, counters) = &mut *guard;
        let stale: Vec<String> = active
            .iter()
            .filter(|(_, t)| match DateTime::parse_from_rfc3339(&t.started_at) {
                Ok(s) => (now - s.with_timezone(&Utc)).num_seconds() > max,
                Err(_) => true,
            })
            .map(|(k, _)| k.clone())
            .collect();
        for k in &stale {
            active.remove(k);
            counters.retain(|(t, _), _| t != k);
        }
        stale.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(consent: Option<&str>) -> CaptureConfig {
        CaptureConfig {
            consent_timestamp: consent.map(str::to_owned),
            trace_level: "detailed",
            trace_schema_version: super::super::trace_schema_version().to_owned(),
            deployment_profile: None,
        }
    }

    fn ev(t: &str, data: Value) -> InboundEvent {
        InboundEvent {
            event_type: t.into(),
            thought_id: "th-1".into(),
            task_id: Some("task-1".into()),
            agent_id_hash: "agenthash".into(),
            timestamp: "2026-12-01T00:00:00Z".into(),
            trace_level: None,
            data,
        }
    }

    #[test]
    fn assembles_and_seals_on_action_result_with_attempt_indexes() {
        let c = TraceCapture::new(cfg(Some("2026-01-01T00:00:00Z")));
        assert_eq!(c.prepare(ev("THOUGHT_START", json!({"a": 1}))), Prepared::Opened);
        assert_eq!(c.prepare(ev("ReasoningEvent.LLM_CALL", json!({}))), Prepared::Appended);
        assert_eq!(c.prepare(ev("LLM_CALL", Value::Null)), Prepared::Appended);
        assert_eq!(
            c.prepare(ev("NOT_AN_EVENT", json!({}))),
            Prepared::Rejected { raw: "NOT_AN_EVENT".into() }
        );
        let Prepared::Ready { trace, level, .. } = c.prepare(ev("ACTION_RESULT", json!({"x": [1]})))
        else {
            panic!("sealed")
        };
        assert_eq!(level, "detailed");
        assert_eq!(c.active_len(), 0);
        let comps = trace["components"].as_array().unwrap();
        assert_eq!(comps.len(), 4);
        assert_eq!(comps[1]["data"]["attempt_index"], 0);
        assert_eq!(comps[2]["data"]["attempt_index"], 1);
        assert_eq!(comps[3]["component_type"], "action");
        assert_eq!(comps[3]["data"], json!({"x": [1], "attempt_index": 0}));
        assert_eq!(trace["trace_id"], "th-1");
        assert_eq!(trace["trace_schema_version"], super::super::trace_schema_version());
    }

    #[test]
    fn no_consent_blocks_the_seal() {
        let c = TraceCapture::new(cfg(None));
        c.prepare(ev("THOUGHT_START", json!({})));
        assert_eq!(
            c.prepare(ev("ACTION_RESULT", json!({}))),
            Prepared::ConsentBlocked { reason: "no_consent" }
        );
    }

    #[test]
    fn the_stamp_follows_persists_supported_versions() {
        let admits = ciris_persist::schema::SUPPORTED_VERSIONS.contains(&"3.2.0");
        assert_eq!(
            super::super::trace_schema_version(),
            if admits { "3.2.0" } else { "3.1.1" }
        );
    }
}
