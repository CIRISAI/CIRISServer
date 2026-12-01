//! The trace path's Python surface on `ciris_server` (feature `python`):
//! `LensClient` with the 0.5 names and signature (CIRISAgent's
//! `accord_metrics` builds it with `from ciris_server import LensClient` and
//! calls `capture_event` / `orphan_sweep`), and the owner-side reads.
//!
//! Sealing signs with the open Engine's composite key (on an agent install,
//! the agent's). The STORE step goes through the `engine=` object the caller
//! passes, when it passes one, by its Python `receive_and_persist` (so the
//! agent's `MockLocalOnlyEngine` wrapper keeps mock traces out of the store
//! exactly as in 0.5); with no `engine=`, through the open Engine directly.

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
    /// "signatures_verified")}`. A seal or store refusal raises
    /// `RuntimeError("capture_event: <token>: <detail>")`; a mock-LLM trace
    /// raises with `trace_mock_llm_refused` after the tee.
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
        let eng = engine()?;
        let to_seal = trace.clone();
        let sealed = block(py, async move {
            let signer = eng
                .composite_signer("ciris_server.LensClient")
                .map_err(|e| PyRuntimeError::new_err(format!("capture_event: {}: {e}", e.kind())))?;
            seal::seal(signer, &to_seal, level).await.map_err(|e| seal_err(&e))
        })?;
        let batch = seal::batch_bytes(
            &sealed,
            level,
            &consent,
            &self.capture.config.trace_schema_version,
            &chrono::Utc::now().to_rfc3339(),
        );
        if let Some(dir) = &self.tee {
            seal::tee(dir, &self.capture.next_tee_name(), &batch);
        }
        if seal::has_mock_llm_call(&trace) {
            return Err(PyRuntimeError::new_err(format!(
                "capture_event: {}: trace {trace_id} carries a mock-LLM call; not stored (CIRISAgent#1244)",
                seal::REFUSAL_MOCK_LLM
            )));
        }
        let (inserted, verified) = match &self.host_engine {
            Some(host) => {
                let summary = host
                    .bind(py)
                    .call_method1("receive_and_persist", (PyBytes::new(py, &batch),))
                    .map_err(|e| PyRuntimeError::new_err(format!("capture_event: engine.receive_and_persist: {e}")))?;
                let d = summary.cast::<PyDict>()?;
                let n = |k: &str| -> PyResult<usize> {
                    d.get_item(k)?
                        .map_or(Ok(0), |v| v.extract::<usize>())
                };
                (n("trace_events_inserted")?, n("signatures_verified")?)
            }
            None => {
                let eng = engine()?;
                let stored = block(py, async move {
                    super::store::persist_batch(&eng, &batch).await.map_err(|e| seal_err(&e))
                })?;
                (stored.trace_events_inserted, stored.signatures_verified)
            }
        };
        out.set_item("outcome", "sealed_and_persisted")?;
        out.set_item("trace_id", trace_id)?;
        out.set_item("trace_events_inserted", inserted)?;
        out.set_item("signatures_verified", verified)?;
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

async fn agent_or_self(eng: &ciris_persist::Engine, agent: Option<String>) -> PyResult<String> {
    match agent.filter(|a| !a.trim().is_empty()) {
        Some(a) => Ok(a),
        None => eng
            .local_derived_key_id()
            .await
            .map_err(|e| PyRuntimeError::new_err(format!("traces: this engine's identity: {e}"))),
    }
}

/// `list_traces(agent=None) -> [dict]` — the trace rows `agent` signed on
/// this store (default: the open Engine's own identity), newest first:
/// `trace_id`, `agent`, `asserted_at_ms`, `blob_sha256`, `byte_len`,
/// `component_count`, `cohort_scope`.
#[pyfunction]
#[pyo3(signature = (agent=None))]
fn list_traces(py: Python<'_>, agent: Option<String>) -> PyResult<Bound<'_, PyAny>> {
    let eng = engine()?;
    let rows = block(py, async move {
        let agent = agent_or_self(&eng, agent).await?;
        super::store::list_traces(&eng, &agent)
            .await
            .map_err(|e| PyRuntimeError::new_err(e.0))
    })?;
    to_py(py, &Value::Array(rows.iter().map(super::store::TraceRow::to_json).collect()))
}

/// `read_trace(trace_id, agent=None) -> dict | None` — the row plus
/// `trace_blob` (the blob's bytes exactly as stored, or `None` when the blob
/// is not held) and `trace` (their parse).
#[pyfunction]
#[pyo3(signature = (trace_id, agent=None))]
fn read_trace<'py>(py: Python<'py>, trace_id: String, agent: Option<String>) -> PyResult<Option<Bound<'py, PyAny>>> {
    let eng = engine()?;
    let got = block(py, async move {
        let agent = agent_or_self(&eng, agent).await?;
        super::store::read_trace(&eng, &agent, &trace_id)
            .await
            .map_err(|e| PyRuntimeError::new_err(e.0))
    })?;
    let Some((row, blob)) = got else {
        return Ok(None);
    };
    let d = to_py(py, &row.to_json())?;
    let trace = blob
        .as_deref()
        .and_then(|b| serde_json::from_slice::<Value>(b).ok());
    d.set_item("trace_blob", blob.as_deref().map(|b| bytes(py, b)))?;
    d.set_item("trace", match &trace {
        Some(t) => Some(to_py(py, t)?),
        None => None,
    })?;
    Ok(Some(d))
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
    m.add_function(wrap_pyfunction!(trace_capabilities, m)?)?;
    m.add_function(wrap_pyfunction!(verify_trace_v3, m)?)?;
    m.add_function(wrap_pyfunction!(import_traces, m)?)?;
    Ok(())
}
