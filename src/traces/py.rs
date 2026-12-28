//! The trace path's Python surface on `ciris_server` (feature `python`):
//! `LensClient` with the 0.5 names and signature (CIRISAgent's
//! `accord_metrics` builds it with `from ciris_server import LensClient` and
//! calls `capture_event` / `orphan_sweep`), and the owner-side reads.
//!
//! 0.6 rev 15 (persist 62.0.2): a captured trace is KEPT LOCALLY
//! (`keep_trace_local`: unscrubbed, no signed row, never crosses). The store
//! step is the open Engine's local door, unless the caller passes an
//! `engine=` object that is not persist's `Engine` (a wrapper such as the
//! agent's `MockLocalOnlyEngine`): then the wrapper decides, through its own
//! `keep_trace_local(trace_json)` when it has one; a wrapper without one
//! stores nothing (as `MockLocalOnlyEngine.receive_and_persist` stored nothing
//! in 0.5). Sharing (scrub + the agent's signature) is
//! `seal_trace_for_sharing`, which nothing calls automatically.

use std::path::PathBuf;
use std::sync::Arc;

use pyo3::exceptions::{PyNotImplementedError, PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict};
use serde_json::Value;

use super::capture::{CaptureConfig, InboundEvent, Prepared, TraceCapture};
use super::seal;
use crate::python::{block, bytes, engine};

fn to_json(py: Python<'_>, obj: &Bound<'_, PyAny>, what: &str) -> PyResult<Value> {
    let s: String = match obj.extract::<String>() {
        Ok(s) => s,
        Err(_) => py.import("json")?.call_method1("dumps", (obj,))?.extract()?,
    };
    serde_json::from_str(&s).map_err(|e| PyValueError::new_err(format!("{what}: not JSON: {e}")))
}

fn to_py<'py>(py: Python<'py>, v: &Value) -> PyResult<Bound<'py, PyAny>> {
    py.import("json")?.call_method1("loads", (v.to_string(),))
}

fn seal_err(e: &seal::SealError) -> PyErr {
    PyRuntimeError::new_err(format!("capture_event: {e}"))
}

/// `LensClient(consent_timestamp, trace_level, engine=None,
/// trace_schema_version=None, deployment_profile=None, ...)`.
#[pyclass(name = "LensClient")]
pub(crate) struct PyLensClient {
    capture: Arc<TraceCapture>,
    host_engine: Option<Py<PyAny>>,
    tee: Option<PathBuf>,
}

#[pymethods]
impl PyLensClient {
    /// The 0.5 constructor. `trace_level` is generic | detailed | full_traces.
    /// `trace_schema_version` defaults to the server's stamp
    /// (`trace_capabilities()["trace_schema_version"]`). An override must be a
    /// label persist admits or the next one ("3.2.0", which persist refuses at
    /// the store until it admits it: `schema_unsupported_version`); any other
    /// is a `ValueError` here, not at the first seal.
    /// `consent_attesting_key_id` and the correlation fields
    /// (`deployment_region` ... `user_longitude`) are accepted and not used by
    /// the local path (see FSD/SERVER_0_6_TRACES_LOCAL.md).
    #[new]
    #[pyo3(signature = (
        consent_timestamp,
        trace_level,
        engine = None,
        trace_schema_version = None,
        deployment_profile = None,
        consent_attesting_key_id = None,
        local_copy_dir = None,
        deployment_region = None,
        deployment_type = None,
        agent_role = None,
        agent_template = None,
        share_location = false,
        user_location = None,
        user_timezone = None,
        user_latitude = None,
        user_longitude = None,
    ))]
    #[allow(clippy::too_many_arguments, unused_variables)]
    fn new(
        py: Python<'_>,
        consent_timestamp: Option<String>,
        trace_level: String,
        engine: Option<&Bound<'_, PyAny>>,
        trace_schema_version: Option<String>,
        deployment_profile: Option<&Bound<'_, PyAny>>,
        consent_attesting_key_id: Option<String>,
        local_copy_dir: Option<String>,
        deployment_region: Option<String>,
        deployment_type: Option<String>,
        agent_role: Option<String>,
        agent_template: Option<String>,
        share_location: bool,
        user_location: Option<String>,
        user_timezone: Option<String>,
        user_latitude: Option<f64>,
        user_longitude: Option<f64>,
    ) -> PyResult<Self> {
        let level = super::capture::wire_level(&trace_level).ok_or_else(|| {
            PyValueError::new_err(format!(
                "trace_level {trace_level:?} is not generic | detailed | full_traces"
            ))
        })?;
        let stamp = trace_schema_version.unwrap_or_else(|| super::trace_schema_version().to_owned());
        if !ciris_persist::schema::SUPPORTED_VERSIONS.contains(&stamp.as_str())
            && stamp != super::NEXT_TRACE_SCHEMA_VERSION
        {
            return Err(PyValueError::new_err(format!(
                "trace_schema_version {stamp:?} is neither one persist admits ({:?}) nor {}",
                ciris_persist::schema::SUPPORTED_VERSIONS,
                super::NEXT_TRACE_SCHEMA_VERSION
            )));
        }
        let deployment_profile = match deployment_profile {
            Some(o) if !o.is_none() => Some(to_json(py, o, "deployment_profile")?),
            _ => None,
        };
        Ok(Self {
            capture: Arc::new(TraceCapture::new(CaptureConfig {
                consent_timestamp: consent_timestamp.filter(|s| !s.trim().is_empty()),
                trace_level: level,
                trace_schema_version: stamp,
                deployment_profile,
            })),
            host_engine: engine.filter(|e| !e.is_none()).map(|e| e.clone().unbind()),
            tee: local_copy_dir.map(PathBuf::from),
        })
    }

    /// The `trace_schema_version` this client stamps.
    #[getter]
    fn trace_schema_version(&self) -> String {
        self.capture.config.trace_schema_version.clone()
    }

    /// Feed one component event. Returns `{"outcome": "opened" | "appended"
    /// | "rejected" (+ "raw") | "consent_blocked" (+ "reason") |
    /// "sealed_and_persisted" (+ "trace_id", "trace_events_inserted",
    /// "trace_llm_calls_inserted", "signatures_verified" (0: the local path
    /// signs nothing), "path": "local" | "host" | "host_declined")} | "not_kept" (path
    /// "host_declined": the host engine has no local door, nothing kept)`. The
    /// outcome keeps its 0.5 name; the trace was kept locally. A store
    /// refusal raises `RuntimeError("capture_event: <token>: <detail>")`; a
    /// mock-LLM trace raises with `trace_mock_llm_refused` after the tee
    /// (which holds the trace as emitted).
    fn capture_event<'py>(
        &self,
        py: Python<'py>,
        component: &Bound<'py, PyDict>,
    ) -> PyResult<Bound<'py, PyDict>> {
        let ev = inbound(py, component)?;
        let out = PyDict::new(py);
        let (trace_id, trace, level, consent) = match self.capture.prepare(ev) {
            Prepared::Opened => {
                out.set_item("outcome", "opened")?;
                return Ok(out);
            }
            Prepared::Appended => {
                out.set_item("outcome", "appended")?;
                return Ok(out);
            }
            Prepared::Rejected { raw } => {
                out.set_item("outcome", "rejected")?;
                out.set_item("raw", raw)?;
                return Ok(out);
            }
            Prepared::ConsentBlocked { reason } => {
                out.set_item("outcome", "consent_blocked")?;
                out.set_item("reason", reason)?;
                return Ok(out);
            }
            Prepared::Ready {
                trace_id,
                trace,
                level,
                consent_timestamp,
            } => (trace_id, trace, level, consent_timestamp),
        };
        if let Some(dir) = &self.tee {
            seal::tee(dir, &self.capture.next_tee_name_in(dir), &serde_json::to_vec(&trace).unwrap_or_default());
        }
        if seal::has_mock_llm_call(&trace) {
            return Err(PyRuntimeError::new_err(format!(
                "capture_event: {}: trace {trace_id} carries a mock-LLM call; not stored (CIRISAgent#1244)",
                seal::REFUSAL_MOCK_LLM
            )));
        }
        let _ = level;
        let mut shared: Option<String> = None;
        let wrapper = match &self.host_engine {
            Some(host) => {
                let persist_engine = py.import("ciris_server")?.getattr("Engine")?;
                if host.bind(py).is_instance(&persist_engine)? { None } else { Some(host) }
            }
            None => None,
        };
        let (inserted, llm_calls, path) = match wrapper {
            Some(host) => {
                let h = host.bind(py);
                if h.hasattr("keep_trace_local")? {
                    let got = h
                        .call_method1("keep_trace_local", (trace.to_string(),))
                        .map_err(|e| PyRuntimeError::new_err(format!("capture_event: engine.keep_trace_local: {e}")))?;
                    let d = got.cast::<PyDict>()?;
                    let n = |k: &str| -> PyResult<usize> { d.get_item(k)?.map_or(Ok(0), |v| v.extract::<usize>()) };
                    (n("events")?, n("llm_calls")?, "host")
                } else {
                    (0, 0, "host_declined")
                }
            }
            None => {
                let eng = engine()?;
                let (kept, word) = block(py, async move {
                    let kept = super::store::keep_local(&eng, &trace).await.map_err(|e| seal_err(&e))?;
                    let word = super::share::share_if_consented(&eng, &trace, &consent).await.word();
                    Ok((kept, word))
                })?;
                shared = Some(word);
                (kept.events, kept.llm_calls, "local")
            }
        };
        // A host engine with no local door kept nothing: say so, not "persisted".
        out.set_item("outcome", if path == "host_declined" { "not_kept" } else { "sealed_and_persisted" })?;
        out.set_item("trace_id", trace_id)?;
        out.set_item("trace_events_inserted", inserted)?;
        out.set_item("trace_llm_calls_inserted", llm_calls)?;
        out.set_item("signatures_verified", 0)?;
        out.set_item("path", path)?;
        // "shared" | "not_consented:<stance>" | "refused:<token>"; absent on a
        // host-wrapped engine (that host owns the share).
        if let Some(word) = shared {
            out.set_item("shared", word)?;
        }
        Ok(out)
    }

    /// Drop in-flight traces older than `max_age_secs`; returns how many.
    #[pyo3(signature = (max_age_secs = 3600))]
    fn orphan_sweep(&self, max_age_secs: u64) -> usize {
        self.capture.orphan_sweep(chrono::Utc::now(), max_age_secs)
    }

    /// In-flight (unsealed) traces.
    fn active_count(&self) -> usize {
        self.capture.active_len()
    }
}

fn inbound(py: Python<'_>, d: &Bound<'_, PyDict>) -> PyResult<InboundEvent> {
    let req = |k: &'static str| -> PyResult<String> {
        d.get_item(k)?
            .ok_or_else(|| PyValueError::new_err(format!("component dict missing required field {k:?}")))?
            .extract::<String>()
            .map_err(|_| PyValueError::new_err(format!("component field {k:?} must be a str")))
    };
    let opt = |k: &'static str| -> PyResult<Option<String>> {
        match d.get_item(k)? {
            Some(v) if !v.is_none() => Ok(Some(v.extract::<String>().map_err(|_| {
                PyValueError::new_err(format!("component field {k:?} must be a str"))
            })?)),
            _ => Ok(None),
        }
    };
    let data = match d.get_item("data")? {
        Some(v) if !v.is_none() => to_json(py, &v, "component data")?,
        _ => Value::Object(serde_json::Map::new()),
    };
    Ok(InboundEvent {
        event_type: req("event_type")?,
        thought_id: req("thought_id")?,
        timestamp: req("timestamp")?,
        agent_id_hash: req("agent_id_hash")?,
        task_id: opt("task_id")?,
        trace_level: opt("trace_level")?,
        data,
    })
}

/// `list_traces(agent_id_hash=None) -> [dict]` — every trace kept on this
/// node (of one agent, when given), newest first: `trace_id`, `thought_id`,
/// `task_id`, `agent_id_hash`, `trace_level`, `trace_schema_version`,
/// `component_count`, `completed_at`.
#[pyfunction]
#[pyo3(signature = (agent_id_hash=None))]
fn list_traces(py: Python<'_>, agent_id_hash: Option<String>) -> PyResult<Bound<'_, PyAny>> {
    let eng = engine()?;
    let traces = block(py, async move {
        super::store::list_local(&eng, agent_id_hash.as_deref().filter(|a| !a.trim().is_empty()))
            .await
            .map_err(|e| PyRuntimeError::new_err(e.0))
    })?;
    to_py(py, &Value::Array(traces.iter().map(super::store::LocalTrace::summary_json).collect()))
}

/// `read_trace(trace_id) -> dict | None` — one trace kept on this node: the
/// summary plus `components` (`event_type`, `attempt_index`, `timestamp`,
/// `data` as kept: the agent's own text, unscrubbed).
#[pyfunction]
fn read_trace(py: Python<'_>, trace_id: String) -> PyResult<Option<Bound<'_, PyAny>>> {
    let eng = engine()?;
    let got = block(py, async move {
        super::store::read_local(&eng, &trace_id)
            .await
            .map_err(|e| PyRuntimeError::new_err(e.0))
    })?;
    got.map(|t| to_py(py, &t.to_json())).transpose()
}

/// `keep_trace_local(trace) -> {"events": int, "llm_calls": int}` — persist's
/// local door for a whole trace (a `CompleteTrace` dict or JSON string), as
/// emitted: no scrub, no signed row; a replay keeps 0. A scope other than
/// `federation` raises `ValueError("trace_local_scope_unsupported: ...")`;
/// any other refusal `RuntimeError("<token>: ...")`. The mock-LLM guard is
/// `LensClient`'s capture step, as in 0.5; this door keeps what it is given.
#[pyfunction]
fn keep_trace_local<'py>(py: Python<'py>, trace: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyAny>> {
    let t = to_json(py, trace, "trace")?;
    let eng = engine()?;
    let kept = block(py, async move {
        super::store::keep_local(&eng, &t).await.map_err(|e| {
            if e.kind == ciris_persist::ingest::TRACE_LOCAL_SCOPE_UNSUPPORTED {
                PyValueError::new_err(e.to_string())
            } else {
                PyRuntimeError::new_err(e.to_string())
            }
        })
    })?;
    to_py(py, &serde_json::json!({"events": kept.events, "llm_calls": kept.llm_calls}))
}

/// `capacity_analysis_consent() -> "granted" | "revoked" | "expired" |
/// "unspecified" | "single_key"` (the node and the agent are one key:
/// nothing is shared) — whether consent to `analyze:capacity` stands for the
/// agent's key, as persist reads it for this node: what the share trigger
/// follows. The agent READS it; the owner states and withdraws it
/// (`POST` / `DELETE /v1/self/consent/capacity-analysis`).
#[pyfunction]
fn capacity_analysis_consent(py: Python<'_>) -> PyResult<&'static str> {
    use ciris_persist::federation::hard_case::ConsentState;
    let eng = engine()?;
    block(py, async move {
        let scorer = crate::node_key::this_node_id(&eng).await.map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let agent = super::share::trace_signer(&eng).await.map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        if agent == scorer {
            return Ok("single_key");
        }
        let st = super::share::consent_to_analysis(&eng, &scorer).await.map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        Ok(match st {
            ConsentState::Granted => "granted",
            ConsentState::Revoked => "revoked",
            ConsentState::Expired => "expired",
            _ => "unspecified",
        })
    })
}

/// `config_value(key) -> str | None` — what stands for `key` on this node's
/// config plane, as JSON text (`"true"`, `"false"`, a number, a quoted
/// string, ...), or `None` when no row stands. The owner's row is read over
/// the node's. RAISES when the answer cannot be told: two claims standing
/// with none in force (`config.key_undecided`) or a row in force that does
/// not read (`config.row_unreadable`). The agent READS config; the owner
/// writes it on the node (`POST /v1/config`, `PUT /v1/config/{key}`). One
/// store read per call. `traces.capture` (bool, absent = off) is the capture
/// switch.
#[pyfunction]
fn config_value(py: Python<'_>, key: &str) -> PyResult<Option<String>> {
    let eng = engine()?;
    let key = key.to_owned();
    block(py, async move {
        let v = crate::graph_config::value_strict(&eng, &key)
            .await
            .map_err(|e| PyRuntimeError::new_err(format!("config_value: {e}")))?;
        v.map(|v| serde_json::to_string(&v).map_err(|e| PyRuntimeError::new_err(format!("config_value: {e}"))))
            .transpose()
    })
}

/// `config_author(key) -> "owner" | "node" | None` — who authored the row in
/// force for `key` on this node's config plane. Raises as `config_value`.
#[pyfunction]
fn config_author(py: Python<'_>, key: &str) -> PyResult<Option<&'static str>> {
    let eng = engine()?;
    let key = key.to_owned();
    block(py, async move {
        crate::graph_config::author_in_force(&eng, &key)
            .await
            .map_err(|e| PyRuntimeError::new_err(format!("config_author: {e}")))
    })
}

/// `seal_trace_for_sharing(trace) -> {"statement": bytes, "trace_blob": bytes}`
/// — the SHARE path's seal, for a trace re-stamped to federation level for
/// sharing: persist's `seal_trace_row` scrubs it at its `trace_level` and the
/// open Engine's key (the agent's) signs the `trace:complete:v1` row. Nothing
/// is stored; no 0.6 code calls it on its own.
#[pyfunction]
fn seal_trace_for_sharing<'py>(py: Python<'py>, trace: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyAny>> {
    let t = to_json(py, trace, "trace")?;
    let eng = engine()?;
    let sealed = block(py, async move {
        super::share::seal_for_sharing(&eng, &t)
            .await
            .map_err(|e| PyRuntimeError::new_err(e.to_string()))
    })?;
    let d = PyDict::new(py);
    d.set_item("statement", bytes(py, &sealed.statement))?;
    d.set_item("trace_blob", bytes(py, &sealed.trace_blob))?;
    Ok(d.into_any())
}

/// `amendment_profile(agent_key_id=None) -> dict` — the kernel's profile of
/// an agent's identity amendments (kernel 0.6.2 `amendment::profile`) over
/// the rows this node holds: `{"state", "undecided_on", "chain", "digests",
/// "profile_sha256", "rows"}` (`crate::amendment_profile`). `agent_key_id` is
/// the agent's identity reference; the default is the open Engine's own.
#[pyfunction]
#[pyo3(signature = (agent_key_id=None))]
fn amendment_profile(py: Python<'_>, agent_key_id: Option<String>) -> PyResult<Bound<'_, PyAny>> {
    let eng = engine()?;
    let v = block(py, async move {
        let agent = match agent_key_id.filter(|a| !a.trim().is_empty()) {
            Some(a) if ciris_verify_core::edition2::identity_ref_thumbprint(&a).is_none() => {
                return Err(PyValueError::new_err(format!(
                    "agent_key_id {a:?} is not an identity reference (urn:ietf:params:oauth:ckt:sha-256:...)"
                )))
            }
            Some(a) => a,
            None => crate::agent_deferral::own_identity(&eng)
                .await
                .map_err(|e| PyRuntimeError::new_err(format!("amendment_profile: {e}")))?,
        };
        crate::amendment_profile::amendment_profile(&eng, &agent)
            .await
            .map_err(|e| PyRuntimeError::new_err(format!("amendment_profile: {e}")))
    })?;
    to_py(py, &v)
}

/// `trace_capabilities() -> dict` — the stamp, the labels and trace formats
/// persist admits.
#[pyfunction]
fn trace_capabilities(py: Python<'_>) -> PyResult<Bound<'_, PyAny>> {
    to_py(py, &super::capabilities())
}

/// `verify_trace_v3(trace, ed25519_pubkey=None) -> bool` — verify a 0.5-form
/// trace (`trace_schema_version` 3.0.0 / 3.1.x, signature members on the
/// trace). Without `ed25519_pubkey`, the key record held for the trace's
/// `signature_key_id` supplies it (`LookupError` when none is held).
#[pyfunction]
#[pyo3(signature = (trace, ed25519_pubkey=None))]
fn verify_trace_v3(py: Python<'_>, trace: &Bound<'_, PyAny>, ed25519_pubkey: Option<Vec<u8>>) -> PyResult<bool> {
    let t = to_json(py, trace, "trace")?;
    let key = match ed25519_pubkey {
        Some(k) => k,
        None => {
            let kid = t
                .get("signature_key_id")
                .and_then(Value::as_str)
                .ok_or_else(|| PyValueError::new_err("the trace names no signature_key_id"))?
                .to_owned();
            let eng = engine()?;
            let held = block(py, async move {
                crate::held_key::held(eng.federation_directory().as_ref(), &kid)
                    .await
                    .map_err(|e| PyRuntimeError::new_err(format!("key record read: {e}")))
            })?;
            held.ok_or_else(|| {
                pyo3::exceptions::PyLookupError::new_err("no key record held for the trace's signature_key_id")
            })?
            .ed25519
        }
    };
    super::legacy::verify_hybrid(&t, &key).map_err(PyValueError::new_err)
}

/// `import_traces(dump_dir)` — 0.5's legacy CIRISLens TimescaleDB importer.
/// Not in 0.6: it wrote the earlier trace form, which persist v62's door
/// refuses (`earlier_form_object`).
#[pyfunction]
#[allow(unused_variables)]
fn import_traces(dump_dir: String) -> PyResult<()> {
    Err(PyNotImplementedError::new_err(
        "0.6: import_traces is not ported (the legacy dump is the earlier trace form, which persist v62 refuses)",
    ))
}

pub(crate) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyLensClient>()?;
    m.add_function(wrap_pyfunction!(list_traces, m)?)?;
    m.add_function(wrap_pyfunction!(read_trace, m)?)?;
    m.add_function(wrap_pyfunction!(keep_trace_local, m)?)?;
    m.add_function(wrap_pyfunction!(seal_trace_for_sharing, m)?)?;
    m.add_function(wrap_pyfunction!(capacity_analysis_consent, m)?)?;
    m.add_function(wrap_pyfunction!(config_value, m)?)?;
    m.add_function(wrap_pyfunction!(config_author, m)?)?;
    m.add_function(wrap_pyfunction!(amendment_profile, m)?)?;
    m.add_function(wrap_pyfunction!(trace_capabilities, m)?)?;
    m.add_function(wrap_pyfunction!(verify_trace_v3, m)?)?;
    m.add_function(wrap_pyfunction!(import_traces, m)?)?;
    Ok(())
}
