//! 0.6 rev 4a — **the THIN `ciris_server` Python module** (feature `python`).
//!
//! CIRISAgent 3.0 reaches persist and the server only through this module,
//! in-process (a phone has no room for a second listener). It is two things
//! in one `.so`, as in 0.5 (one wheel, one engine, one PyO3 type registry):
//!
//! 1. **persist's own pyo3 surface, unchanged** — `ciris_persist::ffi::pyo3::
//!    register` re-hosts persist's `Engine` class (the agent's plain-storage
//!    methods: tasks, thoughts, tickets, correlations, deferrals, graph, tsdb,
//!    audit, secrets, wa_cert, token revocation, incidents, maintenance, local
//!    signing), its exception hierarchy and its free functions. Also importable
//!    as `ciris_server.persist`.
//! 2. **the server's own functions** — below. Each one reads through the
//!    persist `Engine` this process opened from Python
//!    (`ciris_persist::ffi::pyo3::current_rust_engine`), on that engine's
//!    runtime: no second engine, pool or runtime.
//!
//! Errors never panic across the boundary: a read persist does not have yet
//! raises `NotImplementedError("0.6: <read> not yet in persist")`. The mesh
//! verbs read edge 47's `MeshHandle` (`crate::mesh_runtime::current`): the
//! server's boot or `start_mesh` starts it; before that they raise
//! `NotImplementedError("0.6: mesh not started")`.

use std::sync::Arc;

use pyo3::exceptions::{PyLookupError, PyNotImplementedError, PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict};

use ciris_persist::Engine;

const NO_ENGINE: &str = "ciris_server: no persist Engine is open in this process; \
                         construct ciris_server.Engine(...) first";
const MESH_NOT_STARTED: &str = "0.6: mesh not started";

// ── plumbing ─────────────────────────────────────────────────────────────────

/// The process's open persist engine (the one `ciris_server.Engine` built).
pub(crate) fn engine() -> PyResult<Arc<Engine>> {
    match ciris_persist::ffi::pyo3::current_rust_engine() {
        Ok(Some(e)) => Ok(e),
        Ok(None) => Err(PyRuntimeError::new_err(NO_ENGINE)),
        Err(e) => Err(PyRuntimeError::new_err(format!(
            "ciris_server: the open Engine could not be shared: {e}"
        ))),
    }
}

/// A persist federation error as a Python exception. A read the backend
/// does not implement (`Unsupported`) names itself as not yet in persist.
fn fed_err(read: &str, e: ciris_persist::federation::Error) -> PyErr {
    if let ciris_persist::federation::Error::Unsupported { method } = &e {
        return PyNotImplementedError::new_err(format!("0.6: {method} not yet in persist"));
    }
    PyRuntimeError::new_err(format!("{read}: {e}"))
}

/// Drive `fut` on the open engine's long-lived runtime with the GIL released,
/// on a thread this crate sized ([`crate::sized_thread`]).
///
/// It used to poll on the CALLING thread unless that thread carried a tokio
/// context. The calling thread is the host's: the agent's event loop on iOS
/// is a 512 KiB thread, a signed write needs 192 KiB of it in a release build
/// and more than all of it in a debug build (CIRISPersist#1354). The hop also
/// keeps `block_on` from nesting in a host that has its own runtime.
pub(crate) fn block<T, F>(py: Python<'_>, fut: F) -> PyResult<T>
where
    T: Send,
    F: std::future::Future<Output = PyResult<T>> + Send,
{
    let handle =
        ciris_persist::ffi::pyo3::current_runtime_handle().ok_or_else(|| PyRuntimeError::new_err(NO_ENGINE))?;
    py.detach(move || {
        match crate::sized_thread::run("ciris-py-call", crate::sized_thread::CALL_STACK, || handle.block_on(fut)) {
            Ok(Ok(r)) => r,
            Ok(Err(_)) => Err(PyRuntimeError::new_err("ciris_server: worker thread panicked")),
            Err(e) => Err(PyRuntimeError::new_err(format!("ciris_server: could not start a worker thread: {e}"))),
        }
    })
}

pub(crate) fn bytes(py: Python<'_>, b: &[u8]) -> Py<PyBytes> {
    PyBytes::new(py, b).unbind()
}

/// The two public halves of the newest `key:record` statement held about
/// `key_id` (`crate::held_key::held`: persist's new door writes no key table,
/// so the record is read from the held statements). `Ok(None)`: no record.
/// A v62 record is composite, so the ML-DSA-65 half is always present.
async fn held_keys(engine: &Engine, key_id: &str) -> PyResult<Option<(Vec<u8>, Option<Vec<u8>>)>> {
    let held = crate::held_key::held(engine.federation_directory().as_ref(), key_id)
        .await
        .map_err(|e| fed_err("edition2_statements_about(key:record)", e))?;
    Ok(held.map(|h| (h.ed25519, Some(h.ml_dsa_65))))
}

// ── the server's functions ───────────────────────────────────────────────────

/// The bytes a signed-object signature covers: the document kind, a zero
/// byte, the canonical manifest. One composite signature (ML-DSA-65 with
/// Ed25519) over them; the node makes no other kind of signature (CC P1).
fn object_preimage(canonical: &[u8]) -> Vec<u8> {
    let mut pre = Vec::with_capacity(crate::sign_object::KIND.len() + 1 + canonical.len());
    pre.extend_from_slice(crate::sign_object::KIND.as_bytes());
    pre.push(0);
    pre.extend_from_slice(canonical);
    pre
}

/// `sign_object(path, label="") -> str` — sign a file's bytes with this
/// node's key (0.6 rev 20, `crate::sign_object`): the signature covers a
/// manifest (the file's SHA-256 and length, `label`, the signer, the instant),
/// never the file itself. Returns the signature document as JSON. Writes
/// nothing to the graph.
#[pyfunction]
#[pyo3(signature = (path, label = ""))]
fn sign_object(py: Python<'_>, path: String, label: &str) -> PyResult<String> {
    let engine = engine()?;
    let data = std::fs::read(&path).map_err(|e| PyRuntimeError::new_err(format!("sign_object: read {path}: {e}")))?;
    let label = label.to_owned();
    block(py, async move {
        let signer = engine
            .local_derived_key_id()
            .await
            .map_err(|e| PyRuntimeError::new_err(format!("sign_object: this node's key id: {e}")))?;
        let m = crate::sign_object::manifest(&data, &label, &signer, &chrono::Utc::now().to_rfc3339());
        let canon = crate::sign_object::canonical(&m)
            .ok_or_else(|| PyRuntimeError::new_err("sign_object: the manifest is not an object"))?;
        let sig = engine
            .composite_signer("ciris_server.sign_object")
            .map_err(|e| PyValueError::new_err(e.to_string()))?
            .sign_composite(&object_preimage(&canon))
            .await
            .map_err(|e| PyRuntimeError::new_err(format!("sign_object: sign: {e}")))?;
        Ok(crate::sign_object::document(m, &sig).to_string())
    })
}

/// `verify_object(path, signature_json) -> bool` — does the document cover
/// exactly these bytes, and does its composite signature verify against the
/// signer's held `key:record`? `False` is an honest mismatch. A malformed document
/// raises `ValueError`, a signer with no held record `LookupError`: a check
/// that could not be performed is never `False`.
#[pyfunction]
fn verify_object(py: Python<'_>, path: String, signature_json: String) -> PyResult<bool> {
    let engine = engine()?;
    let data = std::fs::read(&path).map_err(|e| PyRuntimeError::new_err(format!("verify_object: read {path}: {e}")))?;
    let doc: serde_json::Value = serde_json::from_str(&signature_json)
        .map_err(|e| PyValueError::new_err(format!("sign_object.bad_json: {e}")))?;
    let Some(claim) = crate::sign_object::claim_over(&data, &doc).map_err(PyValueError::new_err)? else {
        return Ok(false);
    };
    let signer = claim.signer_key_id.clone();
    let held = block(py, async move {
        crate::held_key::held(engine.federation_directory().as_ref(), &signer)
            .await
            .map_err(|e| fed_err("edition2_statements_about(key:record)", e))
    })?;
    let Some(held) = held else {
        return Err(PyLookupError::new_err(format!(
            "sign_object.signer_not_held: no key record held for {}",
            claim.signer_key_id
        )));
    };
    let key = ciris_persist::ask::rows::decode_statement(&held.statement)
        .ok()
        .and_then(|row| ciris_verify_core::edition2::keys::check_key_record(&row.payload).ok())
        .ok_or_else(|| PyRuntimeError::new_err("sign_object: the held key record does not read"))?
        .key;
    Ok(key.verify(&object_preimage(&claim.canonical), &claim.signature).is_ok())
}

/// `enter_background(deadline_secs=5.0) -> dict` — the app is going to the
/// background (Android `onStop`, iOS `sceneDidEnterBackground`;
/// `crate::node_lifecycle`). Live calls are left as `backgrounded`, no
/// periodic loop starts a new pass, and the call waits up to `deadline_secs`
/// for the passes already running. Returns `{"drained", "still_in_pass",
/// "waited_ms", "transport_suspended", "transport", "calls_left"}`;
/// `transport` is one word: `suspended`, `not_quiescent` (the mesh answered
/// that it had not gone quiet), `no_answer` (it had not answered when the
/// deadline passed; its suspend is still running) or `none_registered`.
/// Idempotent.
#[pyfunction]
#[pyo3(signature = (deadline_secs = 5.0))]
fn enter_background(py: Python<'_>, deadline_secs: f64) -> PyResult<Py<PyDict>> {
    let deadline = std::time::Duration::from_secs_f64(deadline_secs.max(0.0));
    let r = py.detach(|| crate::node_lifecycle::enter_background(deadline));
    let d = PyDict::new(py);
    d.set_item("drained", r.drained)?;
    d.set_item("still_in_pass", r.still_in_pass)?;
    d.set_item("waited_ms", u64::try_from(r.waited.as_millis()).unwrap_or(u64::MAX))?;
    d.set_item("transport_suspended", r.transport_suspended)?;
    d.set_item("transport", r.transport)?;
    d.set_item("calls_left", r.calls_left)?;
    Ok(d.unbind())
}

/// `enter_foreground()` — the app is in use again: every paused loop runs its
/// overdue pass at once. Idempotent.
#[pyfunction]
fn enter_foreground(py: Python<'_>) {
    py.detach(crate::node_lifecycle::enter_foreground);
}

/// `end_sessions(wa_id)` — every session of this account ends, and every kept
/// sign-in of it is removed, for a host that changed its password, switched it
/// off or took a role from it. After a restart too. Raises `ValueError` when no
/// account here has that id, `RuntimeError` when it could not be kept.
///
/// ON THIS HOME ONLY. Sessions are sealed and kept per home (`session_state.kv`),
/// not beside the account: where several copies of an agent share one database
/// but not their home, call it in each of them.
#[pyfunction]
fn end_sessions(py: Python<'_>, wa_id: String) -> PyResult<()> {
    let engine = engine()?;
    block(py, async move {
        match crate::auth::store::get(&engine, &wa_id).await {
            Ok(Some(_)) => {}
            Ok(None) => return Err(PyValueError::new_err(format!("end_sessions: no account {wa_id} here"))),
            Err(e) => return Err(PyRuntimeError::new_err(format!("end_sessions: the accounts could not be read: {e}"))),
        }
        crate::auth::remember::end_account(&wa_id, None)
            .await
            .map_err(|e| PyRuntimeError::new_err(format!("end_sessions: {e}")))
    })
}

/// `lifecycle_phase() -> str` — `foreground` or `background`.
#[pyfunction]
fn lifecycle_phase() -> &'static str {
    crate::node_lifecycle::phase().as_str()
}

/// `calls_joined() -> int` — how many calls this device has joined or is
/// joining right now (0 when no node serves calls in this process). A join
/// counts from the moment it is accepted for work. A host reads it before
/// `enter_background`, which leaves live calls. Never waits on the node.
#[pyfunction]
fn calls_joined() -> usize {
    crate::call_routes::calls_joined_now()
}

/// `calls_ringing() -> int` — how many incoming rings are live on this
/// device right now (heard, and not answered, declined or stale). A host
/// that holds its sleep for an unanswered ring reads it beside
/// `calls_joined()`. Never waits on the node.
#[pyfunction]
fn calls_ringing() -> usize {
    crate::call_routes::calls_ringing_now()
}

/// `public_keys(key_id) -> {"ed25519": bytes, "ml_dsa_65": bytes | None} |
/// None` — the raw public halves of the key record persist holds for
/// `key_id`; `None` when it holds none.
#[pyfunction]
fn public_keys(py: Python<'_>, key_id: &str) -> PyResult<Option<Py<PyDict>>> {
    let engine = engine()?;
    let key_id = key_id.to_owned();
    let held = block(py, async move { held_keys(&engine, &key_id).await })?;
    let Some((ed, pqc)) = held else {
        return Ok(None);
    };
    let d = PyDict::new(py);
    d.set_item("ed25519", PyBytes::new(py, &ed))?;
    d.set_item("ml_dsa_65", pqc.map(|p| PyBytes::new(py, &p)))?;
    Ok(Some(d.unbind()))
}

/// `key_record(key_id) -> {ed25519, ml_dsa_65, identity_type} | None` — the
/// held key record's raw public keys plus its identity type (the agent's
/// emergency-shutdown check refuses accord holders by it). Rev 5 reads the
/// held `key:record` statements (`crate::held_key::held`); `identity_type` is
/// the record's roles joined by `,`, as the old key table spelled it.
#[pyfunction]
fn key_record(py: Python<'_>, key_id: &str) -> PyResult<Option<Py<PyDict>>> {
    let engine = engine()?;
    let key_id = key_id.to_owned();
    let rec = block(py, async move {
        crate::held_key::held(engine.federation_directory().as_ref(), &key_id)
            .await
            .map_err(|e| fed_err("edition2_statements_about(key:record)", e))
    })?;
    let Some(rec) = rec else { return Ok(None) };
    let d = PyDict::new(py);
    d.set_item("ed25519", PyBytes::new(py, &rec.ed25519))?;
    d.set_item("ml_dsa_65", PyBytes::new(py, &rec.ml_dsa_65))?;
    d.set_item("identity_type", rec.identity_type.join(","))?;
    Ok(Some(d.unbind()))
}

/// `accord_holders() -> list[dict]` — the accord holders in force for this
/// node, as the Kernel's root lane reads them from the genesis bundle
/// (persist 62.0.3 `Engine::accord_holders`). A legacy holder id ("A1") names
/// no key on 0.6: a holder IS the key record the bundle places. Each dict:
/// `identity_ref`, `kid` (hex thumbprint), `key` (the 1984-byte composite
/// public key: ML-DSA-65 1952 || Ed25519 32), `ml_dsa_65`, `ed25519`,
/// `hardware_class`, `pq_custody`, `record` (hex row id). A root lane that
/// cannot be read raises `RuntimeError` ("not judged"), never an empty list.
#[pyfunction]
fn accord_holders(py: Python<'_>) -> PyResult<Vec<Py<PyDict>>> {
    let engine = engine()?;
    let holders = block(py, async move {
        engine
            .accord_holders()
            .await
            .map_err(|e| PyRuntimeError::new_err(format!("accord_holders: not judged: {e}")))
    })?;
    holders
        .into_iter()
        .map(|h| {
            let d = PyDict::new(py);
            d.set_item("identity_ref", &h.identity_ref)?;
            d.set_item("kid", hex::encode(h.kid))?;
            d.set_item("key", PyBytes::new(py, h.key.as_bytes()))?;
            d.set_item("ml_dsa_65", PyBytes::new(py, h.key.mldsa65_half()))?;
            d.set_item("ed25519", PyBytes::new(py, h.key.ed25519_half()))?;
            d.set_item("hardware_class", &h.hardware_class)?;
            d.set_item("pq_custody", h.pq_custody.as_str())?;
            d.set_item("record", hex::encode(h.record))?;
            Ok(d.unbind())
        })
        .collect()
}

/// `verify_accord_holder_signature(message, identity_ref, composite_sig) -> bool`
/// — is `identity_ref` an accord holder in force here, and does ONE
/// composite signature (ML-DSA-65-Ed25519, 3373 bytes) over the raw
/// `message` verify under its live key (persist 62.0.3)? `True` verifies;
/// `False` is an honest mismatch (`verify_composite_invalid`). A signer that
/// is not a holder in force, is revoked, or has no record covering now
/// raises `PermissionError` (token `accord_signer_not_holder` /
/// `verify_signer_revoked` / `verify_signer_not_covered` leads the
/// message); a malformed call (not an identity reference, a lone component
/// signature) `ValueError`; a check that could not be made (root lane or
/// directory unread, the record waiting on keys not held) `RuntimeError`
/// ("not judged"). A check not performed is never `False`.
#[pyfunction]
fn verify_accord_holder_signature(
    py: Python<'_>,
    message: Vec<u8>,
    identity_ref: String,
    composite_sig: Vec<u8>,
) -> PyResult<bool> {
    use ciris_persist::ask::accord_root::HolderSignatureError as H;
    use ciris_persist::federation::edition2::composite_verify::CompositeVerifyError as C;
    use pyo3::exceptions::PyPermissionError;
    let engine = engine()?;
    let r = block(py, async move {
        Ok(engine.verify_accord_holder_signature(&message, &identity_ref, &composite_sig).await)
    })?;
    match r {
        Ok(_) => Ok(true),
        Err(H::Composite(C::Invalid(_))) => Ok(false),
        Err(e @ (H::NotHolder(_) | H::Composite(C::Revoked(_) | C::NotCovered { .. }))) => {
            Err(PyPermissionError::new_err(e.to_string()))
        }
        Err(e @ H::Composite(C::NotIdentityRef(_) | C::ComponentSignature { .. })) => {
            Err(PyValueError::new_err(e.to_string()))
        }
        Err(e) => Err(PyRuntimeError::new_err(format!("verify_accord_holder_signature: not judged: {e}"))),
    }
}

/// `node_owner() -> str | None` — the owner's identity-ref from this node's
/// owner binding (persist's owner reading, `ask::seats::owner_reading`);
/// `None` on an unclaimed node.
#[pyfunction]
fn node_owner(py: Python<'_>) -> PyResult<Option<String>> {
    let engine = engine()?;
    block(py, async move {
        // THIS NODE: on a split home the engine's own key is the agent's.
        let node = crate::node_key::this_node_id(&engine)
            .await
            .map_err(|e| PyRuntimeError::new_err(format!("node_owner: this node's key id: {e:#}")))?;
        crate::auth::ownership::node_owner(&engine, &node)
            .await
            .map_err(|e| PyRuntimeError::new_err(format!("node_owner: {e}")))
    })
}

async fn signer_standing_of(engine: &Engine, identity_ref: &str) -> PyResult<Option<&'static str>> {
    crate::auth::ownership::signer_refusal(engine, identity_ref)
        .await
        .map_err(PyRuntimeError::new_err)
}

fn standing_dict(py: Python<'_>, identity_ref: Option<&str>, reason: Option<&str>) -> PyResult<Py<PyDict>> {
    let d = PyDict::new(py);
    d.set_item("identity_ref", identity_ref)?;
    d.set_item("verifiable", identity_ref.is_some() && reason.is_none())?;
    d.set_item("reason", reason)?;
    Ok(d.unbind())
}

/// `signer_standing(identity_ref) -> {"identity_ref", "verifiable", "reason"}`
/// — can this node verify a composite signature by `identity_ref` right now?
/// `verifiable` is true only when its key record is held here, live and
/// covers now. Otherwise `reason` is persist's token: `verify_unknown_key`
/// (no record held), `verify_signer_revoked`, `verify_signer_not_covered`,
/// `verify_signer_waiting`, `verify_not_identity_ref`. A directory that could
/// not be read raises: a check not made is never `verifiable: False`.
#[pyfunction]
fn signer_standing(py: Python<'_>, identity_ref: &str) -> PyResult<Py<PyDict>> {
    let engine = engine()?;
    let id = identity_ref.to_owned();
    let reason = block(py, async move { signer_standing_of(&engine, &id).await })?;
    standing_dict(py, Some(identity_ref), reason)
}

/// `owner_standing() -> {"identity_ref", "verifiable", "reason"}` — the
/// positive observation a first run waits for: this node has an owner
/// (`identity_ref`, from its live owner binding) AND a command the owner
/// signs verifies here now (`verifiable`). On an unclaimed node
/// `identity_ref` is `None`, `verifiable` false, `reason` `node_unclaimed`.
/// A claim admits the owner's key record before the binding, so a claimed
/// node reads `verifiable: True` from the moment `node_owner()` names one.
#[pyfunction]
fn owner_standing(py: Python<'_>) -> PyResult<Py<PyDict>> {
    let engine = engine()?;
    let (owner, reason) = block(py, async move {
        // THIS NODE: on a split home the engine's own key is the agent's.
        let node = crate::node_key::this_node_id(&engine)
            .await
            .map_err(|e| PyRuntimeError::new_err(format!("owner_standing: this node's key id: {e:#}")))?;
        let owner = crate::auth::ownership::node_owner(&engine, &node)
            .await
            .map_err(|e| PyRuntimeError::new_err(format!("owner_standing: {e}")))?;
        let reason = match &owner {
            None => Some("node_unclaimed"),
            Some(o) => signer_standing_of(&engine, o).await?,
        };
        Ok::<_, PyErr>((owner, reason))
    })?;
    standing_dict(py, owner.as_deref(), reason)
}

/// `check_build(project, version, target, root, walk="listed_directories")
/// -> dict` — a host's own installed files under `root` against the build
/// record of `project` `version` `target` held by this process's node
/// (CIRISServer#1091). The same code and the same members as the node's
/// `manifest` in `GET /v1/system/verify-status` (`crate::self_manifest`),
/// with every path Verify reported (`files_failed`, `files_failed_by_class`):
/// the caller is the host itself. `walk`: `listed_directories` (the tree's
/// folders in a shared site-packages; the default) or `whole_root` (an app
/// folder that holds the tree alone). Runs off the async threads with the
/// GIL released; a seat may be asked about the project's pipeline, which
/// can take up to 20 s. Raises when no node store is open in this process.
#[pyfunction]
#[pyo3(signature = (project, version, target, root, walk="listed_directories"))]
fn check_build(py: Python<'_>, project: &str, version: &str, target: &str, root: &str, walk: &str) -> PyResult<Py<PyAny>> {
    let Some(walk) = crate::self_manifest::Walk::of_word(walk) else {
        return Err(PyValueError::new_err(format!(
            "check_build: walk {walk:?}; one of listed_directories, whole_root"
        )));
    };
    if project.is_empty() || version.is_empty() || target.is_empty() || root.is_empty() {
        return Err(PyValueError::new_err("check_build: project, version, target and root are required"));
    }
    let engine = engine()?;
    let subject = crate::self_manifest::Subject { project: project.to_owned(), version: version.to_owned(), target: target.to_owned() };
    let root = std::path::PathBuf::from(root);
    let report = block(py, async move {
        let upstream = crate::registry_builds::SeatsUpstream::new(Arc::clone(&engine));
        Ok(crate::self_manifest::check_build(&engine, &upstream, &subject, &root, walk, crate::self_manifest::LANDING).await)
    })?;
    let doc = report.to_json_for_host().to_string();
    Ok(py.import("json")?.call_method1("loads", (doc,))?.unbind())
}

/// `canonical_servers() -> [str]` — the identity-refs of the serve seats in
/// force for this node; empty before genesis.
#[pyfunction]
fn canonical_servers(py: Python<'_>) -> PyResult<Vec<String>> {
    let engine = engine()?;
    block(py, async move {
        // The seats in force for this node's reader (persist 63.1).
        let seats = engine
            .seats_in_force_for_node()
            .await
            .map_err(|e| PyRuntimeError::new_err(format!("canonical_servers: the seats in force: {e}")))?;
        Ok(seats.into_iter().map(|s| s.identity_ref).collect())
    })
}

/// `rows_about(subject, family=None) -> [bytes]` — the held edition-2
/// statements (COSE bytes, as received) whose `sub` is `subject` (persist's
/// `edition2_statements_about`). With no `family`, every family persist maps.
#[pyfunction]
#[pyo3(signature = (subject, family=None))]
fn rows_about(py: Python<'_>, subject: &str, family: Option<&str>) -> PyResult<Vec<Py<PyBytes>>> {
    let engine = engine()?;
    let subject = subject.to_owned();
    let families: Vec<String> = match family {
        Some(f) => vec![f.to_owned()],
        None => {
            let mut v: Vec<String> = ciris_persist::federation::edition2::payloads::FAMILIES
                .iter()
                .map(|f| f.family.to_owned())
                .collect();
            v.push(ciris_persist::federation::edition2::emit::KEY_RECORD_FAMILY.to_owned());
            v.sort();
            v.dedup();
            v
        }
    };
    let rows = block(py, async move {
        let dir = engine.federation_directory();
        let mut out = Vec::new();
        for f in &families {
            out.extend(
                dir.edition2_statements_about(f, &subject)
                    .await
                    .map_err(|e| fed_err("edition2_statements_about", e))?,
            );
        }
        Ok(out)
    })?;
    Ok(rows.iter().map(|r| bytes(py, r)).collect())
}

/// `audit_canonicalize_for_signing(entry) -> bytes` — the exact bytes an
/// audit entry's signature covers, as persist owns them in v62
/// (`audit::verify::entry_signing_preimage`: tenant, signer, sequence,
/// `prev_hash`, `entry_hash`, domain-separated). `entry` is the AuditEntry as
/// a JSON string or a dict; `entry_hash` must already be filled. Raises
/// `ValueError` for a malformed entry.
#[pyfunction]
fn audit_canonicalize_for_signing(py: Python<'_>, entry: &Bound<'_, PyAny>) -> PyResult<Py<PyBytes>> {
    let json: String = match entry.extract::<String>() {
        Ok(s) => s,
        Err(_) => py.import("json")?.call_method1("dumps", (entry,))?.extract()?,
    };
    let entry: ciris_persist::audit::AuditEntry = serde_json::from_str(&json)
        .map_err(|e| PyValueError::new_err(format!("AuditEntry JSON decode: {e}")))?;
    let pre = ciris_persist::audit::verify::entry_signing_preimage(&entry)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok(bytes(py, &pre))
}

// ── identity and the mesh verbs (edge 47's MeshHandle) ──────────────────────

/// `signer_key_id() -> str` — this node's identity-ref (the open engine's
/// composite key).
#[pyfunction]
fn signer_key_id(py: Python<'_>) -> PyResult<String> {
    let engine = engine()?;
    block(py, async move {
        engine
            .local_derived_key_id()
            .await
            .map_err(|e| PyRuntimeError::new_err(format!("signer_key_id: {e}")))
    })
}

/// `finish_pending_reset(home) -> bool`: finish a reset or wipe the last
/// process of `home` could not (it held files open; on Windows that is the
/// store itself). Clears what `<home>/reset_pending.json` names, then removes
/// that file; returns whether there was one. Raises `RuntimeError`, naming
/// the paths in use, when data or keys still cannot be removed: the record
/// stays and nothing must be started on that home.
///
/// Starts no runtime and opens no store or key. A host that opens files in
/// the home before it starts the node (the assistant opens the shared store
/// first) calls this BEFORE anything else in the process; the node's own
/// start runs the same step for a bare node.
#[pyfunction]
#[pyo3(signature = (home=None))]
fn finish_pending_reset(home: Option<String>) -> PyResult<bool> {
    let home = std::path::PathBuf::from(home.unwrap_or_else(|| crate::config::DEFAULT_CIRIS_HOME.to_string()));
    let key_id = crate::home_key_id(&home);
    let cfg = crate::config::ServerConfig::from_home(home, key_id)
        .map_err(|e| PyRuntimeError::new_err(format!("finish_pending_reset: {}", crate::error_chain::render(&e))))?;
    match crate::system_data::finish_pending(&cfg, crate::system_data::Start::BeforeAnythingOpens) {
        Ok(done) => {
            if done {
                // No log is open this early: the console is the only place.
                eprintln!("ciris-server: finished the Start over or Erase everything the last process could not; starting as first run");
            }
            Ok(done)
        }
        Err(e) => {
            eprintln!("ciris-server: {e}");
            Err(PyRuntimeError::new_err(e.to_string()))
        }
    }
}

/// `crate_version() -> str` — this server's version.
#[pyfunction]
fn crate_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

fn mesh() -> PyResult<Arc<crate::mesh_runtime::MeshRuntime>> {
    crate::mesh_runtime::current().ok_or_else(|| PyNotImplementedError::new_err(MESH_NOT_STARTED))
}

/// `start_mesh(home, listen=None, bootstrap=None, announced=False) -> str` —
/// start edge 47's mesh on the open Engine (its key record and route row are
/// put first, as at the server's boot); returns the node's destination hash
/// (hex). `home` holds the transport identity and the sealed room-key store.
/// Raises `RuntimeError` when edge refuses the start (its token is in the log).
#[pyfunction]
#[pyo3(signature = (home, listen=None, bootstrap=None, announced=false))]
fn start_mesh(
    py: Python<'_>,
    home: &str,
    listen: Option<&str>,
    bootstrap: Option<Vec<String>>,
    announced: bool,
) -> PyResult<String> {
    if let Some(m) = crate::mesh_runtime::current() {
        return Ok(hex::encode(m.destination()));
    }
    let engine = engine()?;
    let parse = |a: &str| {
        a.parse::<std::net::SocketAddr>()
            .map_err(|e| PyValueError::new_err(format!("{a}: not a host:port ({e})")))
    };
    let listen = listen.map(parse).transpose()?;
    let bootstrap = bootstrap
        .unwrap_or_default()
        .iter()
        .map(|a| parse(a))
        .collect::<PyResult<Vec<_>>>()?;
    let home = std::path::PathBuf::from(home);
    block(py, async move {
        // The mesh is the NODE on the wire, as compose starts it: on a split
        // home the node-signed engine and the node key; an engine whose own
        // key is typed `agent` with no node key held here is refused by name.
        let (engine, key_id) = crate::node_key::mesh_identity(&engine)
            .await
            .map_err(|e| PyRuntimeError::new_err(format!("start_mesh: {e}")))?;
        let owned = crate::auth::ownership::node_owner(&engine, &key_id)
            .await
            .map(|o| o.is_some())
            .unwrap_or(false);
        // A node with a listener that is not a phone forwards for the nodes
        // linked to it (#944/#926).
        let transport = listen.is_some() && !crate::setup_options::NodeClass::of_host().is_phone();
        // The owner's router port-mapping answer, as at the server's boot.
        let port_mapping = crate::self_network::mapping_on(
            crate::config_reconcile::resolve(&engine).await.port_mapping,
            crate::host_kind::is_server_install(),
            crate::compose::bootstrap_is_overridden(),
        );
        let start = crate::mesh_runtime::MeshStart {
            identity_dir: home.join("identity"),
            data_dir: home.join("data"),
            key_id,
            listen,
            bootstrap,
            ws: crate::mesh_runtime::WebSocketMesh::default(),
            serve_nodes: Vec::new(),
            announced,
            owned,
            mail_host: None,
            call_ports: None,
            choices: crate::setup_options::load(&home)
                .map(|c| (c, crate::setup_options::NodeClass::of_host())),
            interfaces: Vec::new(),
            transport,
            port_mapping,
        };
        match crate::mesh_runtime::MeshRuntime::start(engine, start).await {
            Ok(Some(m)) => Ok(hex::encode(m.destination())),
            Ok(None) => Err(PyRuntimeError::new_err("start_mesh: edge refused the start (see the log)")),
            Err(e) => Err(PyRuntimeError::new_err(format!("start_mesh: {e:#}"))),
        }
    })
}

/// `knows_peer(key_id) -> bool` — a link is attributed to that node now (or
/// a replication session for it is kept).
#[pyfunction]
fn knows_peer(key_id: &str) -> PyResult<bool> {
    Ok(mesh()?.knows_peer(key_id))
}

/// `resolve_peer_kex_pubkeys(key_id) -> {transit_xwing, reticulum_x25519,
/// reticulum_ed25519, destination} | None` — the keys of the node's route in
/// force, read from the store now; `None` when no route is usable.
#[pyfunction]
fn resolve_peer_kex_pubkeys(py: Python<'_>, key_id: &str) -> PyResult<Option<Py<PyDict>>> {
    let m = mesh()?;
    let peer = key_id.to_owned();
    let ans = block(py, async move {
        m.route_of(&peer)
            .await
            .map_err(|e| PyRuntimeError::new_err(format!("resolve_peer_kex_pubkeys: {e}")))
    })?;
    let ciris_edge::store_port::RouteAnswer::Usable { route, .. } = ans else {
        return Ok(None);
    };
    let d = PyDict::new(py);
    d.set_item("transit_xwing", PyBytes::new(py, &route.transit_xwing_pubkey[..]))?;
    d.set_item("reticulum_x25519", PyBytes::new(py, &route.reticulum_x25519_pubkey))?;
    d.set_item("reticulum_ed25519", PyBytes::new(py, &route.reticulum_ed25519_pubkey))?;
    d.set_item("destination", hex::encode(route.destination_hash))?;
    Ok(Some(d.unbind()))
}

/// `list_peers() -> [ {peer, destination, attributed, state, since_ms} ]` —
/// every keyed link.
#[pyfunction]
fn list_peers(py: Python<'_>) -> PyResult<Vec<Py<PyDict>>> {
    let m = mesh()?;
    let mut out = Vec::new();
    for p in m.peers_json() {
        let d = PyDict::new(py);
        if let Some(o) = p.as_object() {
            for (k, v) in o {
                match v {
                    serde_json::Value::Null => d.set_item(k, py.None())?,
                    serde_json::Value::Bool(b) => d.set_item(k, *b)?,
                    serde_json::Value::Number(n) => d.set_item(k, n.as_u64().unwrap_or(0))?,
                    serde_json::Value::String(s) => d.set_item(k, s)?,
                    other => d.set_item(k, other.to_string())?,
                }
            }
        }
        out.push(d.unbind());
    }
    Ok(out)
}

/// `metrics_snapshot() -> {token: int}` — every mesh counter, summed over
/// its scopes.
#[pyfunction]
fn metrics_snapshot() -> PyResult<std::collections::BTreeMap<String, u64>> {
    Ok(mesh()?.metrics_totals())
}

/// `close() -> None` — stop the mesh (bounded at 5 s in all: its tasks get
/// 4 s, then are aborted, and the last second is the layers' under them;
/// `mesh_runtime::SHUTDOWN_DEADLINE`, `LAYER_SHUTDOWN_SHARE`). A no-op when
/// no mesh runs.
#[pyfunction]
fn close(py: Python<'_>) -> PyResult<()> {
    let Some(m) = crate::mesh_runtime::current() else {
        return Ok(());
    };
    block(py, async move {
        m.shutdown(crate::mesh_runtime::SHUTDOWN_DEADLINE).await;
        Ok(())
    })
}

// ── the agent's deferral rows (rev 10) ─────────────────────────────────────

/// An [`crate::agent_deferral::AgentRowError`] as a Python exception whose
/// message starts with its stable `reason_id`: `ValueError` for bad input,
/// `PermissionError` for a refusal of authority, `RuntimeError` for a store
/// failure.
fn agent_row_err(e: crate::agent_deferral::AgentRowError) -> PyErr {
    use crate::agent_deferral::AgentRowError as E;
    let msg = e.to_string();
    match e {
        E::BadInput(_) | E::UnknownDeferral(_) => PyValueError::new_err(msg),
        E::NotSignedIn | E::Delegated | E::ResolverHasNoKey | E::NoIdentity | E::Refused(_) => {
            pyo3::exceptions::PyPermissionError::new_err(msg)
        }
        E::Store(_) => PyRuntimeError::new_err(msg),
    }
}

/// `emit_deferral_request(deferral_id, task_id, thought_id, reason_digest,
/// domain_hint=None, room_id=None) -> str` — the request's row id (hex).
/// Signs `deferral:request:v1` with this engine's (the agent's) key, about
/// itself. Persist 62's row carries only `deferral_id` and `reason_digest`:
/// `task_id`, `thought_id`, `domain_hint` and `room_id` are accepted for the
/// 0.5 call shape and stay with the agent (not written): a deferral goes to the
/// agent's steward, whatever room it came up in (CC 3.1.9).
#[pyfunction]
#[pyo3(signature = (deferral_id, task_id=None, thought_id=None, reason_digest=None, domain_hint=None, room_id=None))]
fn emit_deferral_request(
    py: Python<'_>,
    deferral_id: String,
    task_id: Option<String>,
    thought_id: Option<String>,
    reason_digest: Option<String>,
    domain_hint: Option<String>,
    room_id: Option<String>,
) -> PyResult<String> {
    let _ = (task_id, thought_id, domain_hint, room_id);
    let engine = engine()?;
    let reason = reason_digest.ok_or_else(|| PyValueError::new_err("deferral.bad_input: reason_digest is required"))?;
    block(py, async move {
        crate::agent_deferral::emit_deferral_request(&engine, &deferral_id, &reason)
            .await
            .map_err(agent_row_err)
    })
}

/// `emit_deferral_response(request_id, approved, bearer=None,
/// amendment_digest=None) -> str` — the answer's row id (hex). Signed with
/// the Wise Authority's OWN key: `bearer` is the resolver's session, and
/// only this node's owner (not delegated) has a pen here; anyone else raises
/// `PermissionError("deferral.resolver_has_no_key: ...")`.
#[pyfunction]
#[pyo3(signature = (request_id, approved, bearer=None, amendment_digest=None))]
fn emit_deferral_response(
    py: Python<'_>,
    request_id: String,
    approved: bool,
    bearer: Option<String>,
    amendment_digest: Option<String>,
) -> PyResult<String> {
    let engine = engine()?;
    // No owner seed location in this process: there is no owner pen here, a
    // refusal of standing (PermissionError), never an outage.
    let (seed_dir, default_alias) = crate::node_key::held_user_seed_dir().ok_or_else(|| {
        pyo3::exceptions::PyPermissionError::new_err(format!(
            "{}: this process registered no owner seed location, so it holds no owner pen",
            crate::agent_deferral::AgentRowError::ResolverHasNoKey.reason_id()
        ))
    })?;
    let alias = crate::active_user_alias(&seed_dir, &default_alias);
    block(py, async move {
        crate::agent_deferral::emit_deferral_response(
            &engine,
            bearer.as_deref(),
            &alias,
            seed_dir,
            &request_id,
            approved,
            amendment_digest.as_deref(),
        )
        .await
        .map_err(agent_row_err)
    })
}

/// `emit_identity_amendment(amendment_digest, authorized_by,
/// request_id=None, prev=None) -> str` — the amendment's row id (hex).
/// Signed with this engine's (the agent's) key; `authorized_by` is the
/// approving response, `prev` the amendment it follows (`None`: the base
/// link). No authorisation verdict is made here: that is the kernel's chain
/// verdict (0.5.7 / 0.6), and in 62.0 no amendment counts. `request_id` is
/// accepted for the 0.5 call shape and not read.
#[pyfunction]
#[pyo3(signature = (amendment_digest, authorized_by, request_id=None, prev=None))]
fn emit_identity_amendment(
    py: Python<'_>,
    amendment_digest: String,
    authorized_by: String,
    request_id: Option<String>,
    prev: Option<String>,
) -> PyResult<String> {
    let _ = request_id;
    let engine = engine()?;
    block(py, async move {
        crate::agent_deferral::emit_identity_amendment(&engine, &amendment_digest, &authorized_by, prev.as_deref())
            .await
            .map_err(agent_row_err)
    })
}

/// `deferrals_of(agent=None) -> str` — JSON `{agent, requests, responses,
/// amendments}` (row ids, hex) held about `agent` (this engine's agent by
/// default): persist's `ask::reads::deferrals_of`.
#[pyfunction]
#[pyo3(signature = (agent=None))]
fn deferrals_of(py: Python<'_>, agent: Option<String>) -> PyResult<String> {
    let engine = engine()?;
    block(py, async move {
        let v = crate::agent_deferral::deferrals_of(&engine, agent.as_deref())
            .await
            .map_err(agent_row_err)?;
        Ok(v.to_string())
    })
}

/// `deferral_rows(ids) -> str` — JSON list, one entry per row id: the held
/// row's members, or `null`.
#[pyfunction]
fn deferral_rows(py: Python<'_>, ids: Vec<String>) -> PyResult<String> {
    let engine = engine()?;
    block(py, async move {
        let v = crate::agent_deferral::deferral_rows(&engine, &ids)
            .await
            .map_err(agent_row_err)?;
        Ok(serde_json::Value::Array(v).to_string())
    })
}

/// `agent_graph_changes(since=0) -> str | None` — JSON `{next, all, nodes,
/// of_another_owner, agent, owner, not_ready, places, keyless}`: the nodes of the agent's graph that
/// another place it runs in wrote or deleted since the call that answered
/// `since` (`crate::agent_state`). `all`: read everything again. `agent` is whose
/// records the graph keeps: a host that has not put its nodes as that agent does
/// so now. `owner` is the agent's owner, absent while it is not known; what the
/// host kept beside the graph for one owner is never another's, and
/// `of_another_owner` says that something of a former owner's went since then.
/// `None` where no loop keeps the graph: no node runs in this process, or
/// one whose key is its agent's too. It reads memory only, for a host that asks
/// every few seconds.
#[pyfunction]
#[pyo3(signature = (since=0))]
fn agent_graph_changes(since: u64) -> PyResult<Option<String>> {
    crate::agent_state::current()
        .map(|agent| serde_json::to_string(&agent.changes(since)))
        .transpose()
        .map_err(|e| PyRuntimeError::new_err(format!("agent_graph_changes: {e}")))
}

/// `agent_who_decides(what, asked_ms) -> str | None` — JSON `{who, place, at_ms,
/// outcome, why}`: who decides `what` (`wakeup`, `shutdown`) for all the places
/// the agent runs in (`crate::agent_decisions`), of which this one was asked at
/// `asked_ms` (POSIX ms, the same at every call about one question). `who` is
/// `here` (this place does, and says so with `agent_has_decided`), `elsewhere`
/// (`place` is deciding since `at_ms`: ask again) or `decided` (`outcome`, at
/// `at_ms`, by `place`, and its `why` where it gave one). `None` where no loop
/// keeps the agent's graph, as for `agent_graph_changes`. Blocks until the other
/// nodes that are linked have answered, which can take seconds.
#[pyfunction]
fn agent_who_decides(py: Python<'_>, what: String, asked_ms: i64) -> PyResult<Option<String>> {
    let Some(agent) = crate::agent_state::current() else { return Ok(None) };
    block(py, async move {
        let who = agent.who_decides(&what, asked_ms).await;
        serde_json::to_string(&who).map(Some).map_err(|e| PyRuntimeError::new_err(format!("agent_who_decides: {e}")))
    })
}

/// `agent_has_decided(what, asked_ms, outcome, why=None)` — tells the agent's
/// other places what this one has decided of what it was asked at `asked_ms`.
/// `completed` holds for an hour, any other word answers those who are waiting
/// for it. `None`: it could not decide, so another place does.
#[pyfunction]
#[pyo3(signature = (what, asked_ms, outcome, why=None))]
fn agent_has_decided(
    py: Python<'_>,
    what: String,
    asked_ms: i64,
    outcome: Option<String>,
    why: Option<String>,
) -> PyResult<()> {
    let Some(agent) = crate::agent_state::current() else { return Ok(()) };
    block(py, async move {
        agent.has_decided(&what, asked_ms, outcome.as_deref(), why.as_deref()).await;
        Ok(())
    })
}

/// `_test_claim(home, owner_seed_hex) -> dict` — TEST-ONLY (feature
/// `test-anchor`; absent from the release wheel). Claims the node behind the
/// open Engine for an owner whose Ed25519 seed is `owner_seed_hex` (64 hex),
/// in process: the node's key record, the owner's software key in
/// `<home>/user_seeds`, the owner binding through `POST /v1/setup/root`, a
/// Root WA session, and the owner seed location registered for this process.
/// Answers `{node, owner, bearer, seed_dir}`; pass `bearer` to
/// `emit_deferral_response`.
#[cfg(feature = "test-anchor")]
#[pyfunction]
#[pyo3(name = "_test_claim")]
fn py_test_claim(py: Python<'_>, home: String, owner_seed_hex: String) -> PyResult<Py<PyDict>> {
    let seed: [u8; 32] = hex::decode(owner_seed_hex.trim())
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
        .ok_or_else(|| PyValueError::new_err("_test_claim: owner_seed_hex must be 64 hex characters (32 bytes)"))?;
    let engine = engine()?;
    let c = block(py, async move {
        crate::test_claim::claim_probe_home(&engine, std::path::Path::new(&home), seed)
            .await
            .map_err(|e| PyRuntimeError::new_err(format!("_test_claim: {e:#}")))
    })?;
    let d = PyDict::new(py);
    d.set_item("node", c.node)?;
    d.set_item("owner", c.owner)?;
    d.set_item("bearer", c.bearer)?;
    d.set_item("seed_dir", c.seed_dir.display().to_string())?;
    Ok(d.unbind())
}

// ── the module ───────────────────────────────────────────────────────────────

/// persist's Python surface, registered by persist itself
/// (`ciris_persist::ffi::pyo3::register`, restored at 9d519b23): the
/// `Engine` class, its exception types and its module functions
/// (`reset_engine`, `engine_teardown_wait`, `engine_teardowns_in_flight`,
/// `set_caller_scope`, ...). It sets `__version__` to persist's.
fn register_persist(py: Python<'_>, m: &Bound<'_, PyModule>) -> PyResult<()> {
    ciris_persist::ffi::pyo3::register(py, m)
}

/// `ciris_server.persist` — persist's surface as a submodule, registered in
/// `sys.modules` so `from ciris_server.persist import Engine` resolves.
fn add_persist_submodule(py: Python<'_>, m: &Bound<'_, PyModule>) -> PyResult<()> {
    let child = PyModule::new(py, "persist")?;
    register_persist(py, &child)?;
    m.add_submodule(&child)?;
    py.import("sys")?
        .getattr("modules")?
        .set_item("ciris_server.persist", &child)?;
    Ok(())
}

// ── Verify-FFI keep-alive (CIRISServer#232 / CIRISVerify#189) ───────────────
// `ciris-verify-ffi` (rlib) is folded into `_native.so`; nothing in Rust calls
// its `extern "C"` fns (the agent reaches them by ctypes), so `--gc-sections`
// would strip them. The anchor takes the address of every export; a `#[used]`
// static of it keeps them all. `verify_ffi_path()` (python/ciris_server)
// names this `.so` for the agent's loader.
#[used]
static _KEEP_VERIFY_FFI: extern "C" fn() -> usize = ciris_verify_ffi::ciris_verify_ffi_link_anchor;

/// `init_tracing(log_dir=None, filter=None, python_logging=False) -> dict` —
/// initialize the Rust tracing subscriber in the embedding process (the same
/// installer the binary uses; a later call with a `log_dir` attaches the
/// `<log_dir>/ciris-server.log` file sink to the live subscriber). `filter`
/// overrides `RUST_LOG`. Answers `{fresh_subscriber, file_layer_attached,
/// first_write_ok, log_path, sink}`.
#[pyfunction]
#[pyo3(name = "init_tracing", signature = (log_dir=None, filter=None, python_logging=false))]
fn py_init_tracing(
    py: Python<'_>,
    log_dir: Option<String>,
    filter: Option<String>,
    python_logging: bool,
) -> PyResult<Py<PyDict>> {
    use tracing_subscriber::EnvFilter;
    let filter = filter
        .map(EnvFilter::new)
        .or_else(|| EnvFilter::try_from_default_env().ok())
        .unwrap_or_else(|| EnvFilter::new("info"));
    let status = crate::install_or_reattach_tracing(
        log_dir.map(std::path::PathBuf::from).as_deref(),
        filter,
        python_logging,
    );
    let d = PyDict::new(py);
    d.set_item("fresh_subscriber", status.fresh_subscriber)?;
    d.set_item("file_layer_attached", status.file_layer_attached)?;
    d.set_item("first_write_ok", status.first_write_ok)?;
    d.set_item("log_path", status.log_path)?;
    d.set_item("sink", if python_logging { "python_logging" } else { "file" })?;
    Ok(d.unbind())
}

// ── rev 16: the agent's remaining day-one names ─────────────────────────────

/// The flat refusal tokens `resolve_bearer` raises as `PermissionError("<token>: ...")`.
pub const BEARER_NOT_A_SESSION: &str = "bearer_not_a_session";
/// A `sess:` / `dgrant:` bearer this process does not hold live.
pub const BEARER_UNKNOWN_OR_EXPIRED: &str = "bearer_unknown_or_expired";

/// `resolve_bearer(token) -> dict` — who a node-issued bearer on the agent's
/// API is (the agent's `dependencies/auth.py`, `resolve_substrate_session`).
///
/// The verification is the node's own (`auth::session::resolve_bearer`: the
/// session MAC under this process's secret, not ended by logout, its WA row
/// live; a `dgrant:` delegated grant re-checked on the graph). The owner
/// reading is 0.6's: `drive_auth::owner_session` (not delegated, the owner's
/// role, and the node's owner binding, `auth::gate::require_owner_bound`).
///
/// Answers `{wa_id, name, role, scopes, actor, is_owner, owner_key_id,
/// node_owner}`: the 0.5 five plus `is_owner` (this session is the person who
/// owns this node), `owner_key_id` (that owner's key when `is_owner`, else
/// `None`) and `node_owner` (`auth::ownership::node_owner` of this node,
/// whoever the caller is).
///
/// Refusals are `PermissionError` with a flat token:
/// `bearer_not_a_session` (neither `sess:` nor `dgrant:` shaped) and
/// `bearer_unknown_or_expired` (not minted by this process, ended by logout,
/// minted before a restart, its WA row gone or inactive, or a delegated grant
/// expired or withdrawn). An identity store that cannot be read is a
/// `RuntimeError` (an outage, not a verdict), as in 0.5.
#[pyfunction]
#[pyo3(signature = (token))]
fn resolve_bearer(py: Python<'_>, token: String) -> PyResult<Py<PyDict>> {
    use pyo3::exceptions::PyPermissionError;
    let token = token.trim().to_owned();
    let shaped = token.starts_with("sess:") || token.starts_with(crate::auth::session::DELEGATED_TOKEN_PREFIX);
    if !shaped {
        return Err(PyPermissionError::new_err(format!(
            "{BEARER_NOT_A_SESSION}: the bearer is not a node-issued session (sess:) or delegated grant (dgrant:)"
        )));
    }
    let engine = engine().map_err(|e| {
        PyRuntimeError::new_err(format!("resolve_bearer: {e}; the token was NOT judged, do not treat this as a rejection"))
    })?;
    let (caller, owner, node_owner) = block(py, async move {
        let caller = crate::auth::session::resolve_bearer(&engine, &token)
            .await
            .map_err(|e| {
                PyRuntimeError::new_err(format!(
                    "resolve_bearer: identity store unavailable ({e}); the token was NOT judged, \
                     do not treat this as a rejection"
                ))
            })?;
        let Some(caller) = caller else {
            return Ok((None, None, None));
        };
        let mut headers = axum::http::HeaderMap::new();
        if let Ok(v) = axum::http::HeaderValue::from_str(&format!("Bearer {token}")) {
            headers.insert(axum::http::header::AUTHORIZATION, v);
        }
        let owner = crate::drive_auth::owner_session(&engine, &headers).await.ok().map(|o| o.key_id);
        let node = match crate::node_key::wire_identity() {
            Some(w) => Some(w.to_owned()),
            None => engine.local_derived_key_id().await.ok(),
        };
        let node_owner = match node {
            Some(n) => crate::auth::ownership::node_owner(&engine, &n)
                .await
                .map_err(|e| PyRuntimeError::new_err(format!("resolve_bearer: node_owner: {e}")))?,
            None => None,
        };
        Ok((Some(caller), owner, node_owner))
    })?;
    let Some(caller) = caller else {
        return Err(PyPermissionError::new_err(format!(
            "{BEARER_UNKNOWN_OR_EXPIRED}: no live session or delegated grant matches this bearer \
             (forged, ended by logout, minted before this process started, or its grant expired)"
        )));
    };
    let d = PyDict::new(py);
    d.set_item("wa_id", caller.wa_id)?;
    d.set_item("name", caller.name)?;
    d.set_item("role", caller.role.as_str())?;
    // The wire spelling of each permission (serde), as 0.5 answered it.
    let scopes: Vec<String> = caller
        .permissions
        .iter()
        .filter_map(|p| serde_json::to_value(p).ok().and_then(|v| v.as_str().map(str::to_string)))
        .collect();
    d.set_item("scopes", scopes)?;
    d.set_item("actor", caller.actor)?;
    d.set_item("is_owner", owner.is_some())?;
    d.set_item("owner_key_id", owner)?;
    d.set_item("node_owner", node_owner)?;
    Ok(d.unbind())
}

/// `egress_scrub(envelope: dict) -> (envelope, fields_modified, ner_ran,
/// model_digest, applied_trace_level)` — the scrubber the agent hands persist's
/// `Engine(dsn, key, scrubber=egress_scrub, ...)`. The 0.5 function, ported:
/// the rules are persist's own (`ciris_persist::pipeline::scrub::scrub_trace`
/// per trace, through `crate::scrub::EgressScrubber`); the server copies none.
/// `full_traces` with no NER model is treated at `detailed` and says so in the
/// fifth element; the returned envelope keeps its incoming `trace_level`
/// (persist's preservation gate). A malformed envelope or a scrub error is
/// `ValueError("egress_scrub: ...")`.
#[pyfunction]
#[pyo3(signature = (envelope))]
fn egress_scrub(py: Python<'_>, envelope: &Bound<'_, PyAny>) -> PyResult<(Py<PyAny>, usize, bool, Option<String>, String)> {
    let json_mod = py.import("json")?;
    let as_str: String = json_mod
        .call_method1("dumps", (envelope,))
        .and_then(|v| v.extract())
        .map_err(|e| PyValueError::new_err(format!("egress_scrub: envelope is not JSON: {e}")))?;
    let (out, modified, ner_ran, digest, applied) = py
        .detach(|| crate::scrub::scrub_envelope_json(&as_str))
        .map_err(|e| PyValueError::new_err(format!("egress_scrub: {}: {e}", e.kind())))?;
    let obj = json_mod.call_method1("loads", (out,))?;
    Ok((obj.unbind(), modified, ner_ran, digest, applied))
}

/// `consent_disclosure() -> str` — the copy the setup wizard SHOWS, as JSON
/// (`crate::peer::consent_disclosure_json`, the same text
/// `GET /v1/setup/consent-disclosure` serves). The agent's setup route parses
/// it into `ConsentDisclosure`.
#[pyfunction]
fn consent_disclosure() -> String {
    crate::peer::consent_disclosure_json()
}

/// `ciris_server._native.main()` — the console entry point (`ciris-server`,
/// `ciris-server-headless`, `python -m ciris_server ...`, via
/// `python/ciris_server/cli.py`). Runs the node exactly as the `ciris-server`
/// binary's `main` does: the same dispatch (`crate::cli_entry::run_cli`), the
/// same runtime (`node_runtime::build`, worker floor, bounded shutdown).
///
/// Reads PYTHON's `sys.argv[1:]`, not `std::env::args()`: under a console
/// script the OS argv is `python <script> <args>`, and the script path would
/// land as an unknown serve argument (CIRISServer#32). `import-traces` is not
/// a 0.6 verb (the legacy import is gone); it falls to the serve parser and is
/// refused as an unknown argument.
#[pyfunction]
#[pyo3(name = "main")]
fn py_main(py: Python<'_>) -> PyResult<()> {
    let argv: Vec<String> = py.import("sys")?.getattr("argv")?.extract()?;
    let args: Vec<String> = argv.into_iter().skip(1).collect();
    if args.first().map(String::as_str) == Some("import-traces") {
        return Err(PyNotImplementedError::new_err(
            "0.6: import-traces is not in 0.6 (the legacy trace import was removed)",
        ));
    }
    crate::key_tier::apply_apple_store_defaults();
    let run = move || -> PyResult<()> {
        let workers = crate::node_runtime::worker_threads();
        let label = crate::node_runtime::label();
        crate::node_runtime::set_process_name(&label);
        let runtime = crate::node_runtime::build(&label)
            .map_err(|e| PyRuntimeError::new_err(format!("ciris-server: runtime: {e}")))?;
        let result = runtime.block_on(crate::cli_entry::run_cli(args, workers));
        runtime.shutdown_timeout(std::time::Duration::from_secs(5));
        result.map_err(|e| PyRuntimeError::new_err(format!("ciris-server: {}", crate::error_chain::render(&e))))
    };
    py.detach(move || {
        // A thread that already carries a tokio context cannot build and
        // block on a second runtime: serve from a dedicated OS thread.
        if tokio::runtime::Handle::try_current().is_err() {
            return run();
        }
        std::thread::Builder::new()
            .name("ciris-serve-rt".into())
            .spawn(run)
            .map_err(|e| PyRuntimeError::new_err(format!("spawn serve thread: {e}")))?
            .join()
            .unwrap_or_else(|_| Err(PyRuntimeError::new_err("ciris-server: serve thread panicked")))
    })
}

/// Is `data` (the host's `CIRIS_DATA_DIR`) outside `home`? Compared as given,
/// component by component: neither path is resolved, since the directory may
/// not exist (which is the case this is asked for).
fn data_dir_is_outside(home: &std::path::Path, data: &std::path::Path) -> bool {
    !data.starts_with(home)
}

/// Does the node's own data directory hold keyring files while the keyring
/// the environment names (`data/keyring`) holds none? Then an earlier run
/// sealed its seed under `<home>/data/keyring` and this run looks elsewhere
/// (iPhone, 2026-12-09: setup ran with `CIRIS_DATA_DIR=<home>/data`, the
/// saved `.env` said `<home>`, and the relaunch refused to start).
fn keyring_is_stranded(own: &std::path::Path, data: &std::path::Path) -> bool {
    fn holds_files(dir: &std::path::Path) -> bool {
        std::fs::read_dir(dir).is_ok_and(|mut d| d.next().is_some())
    }
    own != data && holds_files(&own.join("keyring")) && !holds_files(&data.join("keyring"))
}

/// `serve_with_python_adapter(adapter, home=None, key_id=None, worker_threads=None,
/// *, listen=None, bootstrap=None, api_listen=None)` — boot the node with agent 3.0's brain
/// folded in (CIRISServer#917; 0.5's entry, restored). Blocks until the node
/// stops (`shutdown_node()`, SIGTERM, SIGINT); the agent calls it on a daemon
/// thread. The node's HTTP API binds loopback unless `api_listen` names
/// another IP (an embedding app is its only client); the mesh keeps `listen`.
///
/// `adapter` is duck-typed (`crate::py_adapter`): `adapter_type`, `enabled`,
/// `proxy_routes() -> [{prefix, upstream}]` (a catch-all reverse proxy per
/// prefix, all methods, headers and body passed through), `start()` (sync, run
/// once the node has composed its persist Engine: the process's open
/// `ciris_server.Engine` when there is one, so the brain and the node share it)
/// and `stop()`. A proxied prefix under any route the node serves itself is a
/// boot error naming both (`crate::brain_fold`). `home` defaults to
/// `/var/lib/ciris`, `key_id` to the key the home holds.
///
/// `listen` (`"host:port"`, the mesh port; the read API binds the next one)
/// and `bootstrap` (a list of `"host:port"`; `[]` dials no one) are the serve
/// flags `--listen` / `--bootstrap`, first call in a process wins; the agent
/// passes neither.
#[pyfunction]
#[pyo3(
    name = "serve_with_python_adapter",
    signature = (adapter, home=None, key_id=None, worker_threads=None, *, listen=None, bootstrap=None, api_listen=None)
)]
#[allow(clippy::too_many_arguments)]
fn py_serve_with_python_adapter(
    py: Python<'_>,
    adapter: Py<PyAny>,
    home: Option<String>,
    key_id: Option<String>,
    worker_threads: Option<usize>,
    listen: Option<String>,
    bootstrap: Option<Vec<String>>,
    api_listen: Option<String>,
) -> PyResult<()> {
    if worker_threads.is_some() {
        crate::node_runtime::set_worker_override(worker_threads);
    }
    // An app that embeds the node (the agent on a phone or a desktop, the
    // desktop app) is its API's only client, on the same device: the API binds
    // loopback unless the host asks otherwise (`api_listen="0.0.0.0"`). The
    // mesh listener keeps its own address. (Eric, 2026-12-14.)
    let api_ip: std::net::IpAddr = match api_listen.as_deref().map(str::trim) {
        None | Some("") => std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        Some(v) => v
            .parse()
            .map_err(|e| PyValueError::new_err(format!("api_listen {v}: not an IP address ({e})")))?,
    };
    crate::config::set_api_host(api_ip);
    if let Some(l) = listen {
        let addr: std::net::SocketAddr =
            l.parse().map_err(|e| PyValueError::new_err(format!("listen {l}: not a host:port ({e})")))?;
        crate::compose::set_listen_override(addr);
    }
    if let Some(peers) = bootstrap {
        let mut out = Vec::new();
        for p in peers {
            out.push(
                p.parse::<std::net::SocketAddr>()
                    .map_err(|e| PyValueError::new_err(format!("bootstrap {p}: not a host:port ({e})")))?,
            );
        }
        crate::compose::set_bootstrap_override(out);
    }
    let home = std::path::PathBuf::from(home.unwrap_or_else(|| crate::config::DEFAULT_CIRIS_HOME.to_string()));
    // Before anything can block: a field hang is then attributable to a phase.
    eprintln!(
        "ciris-server: serve_with_python_adapter entered (home={}): tracing, adapter config, \
         ServerConfig::from_home, compose",
        home.display()
    );
    crate::init_tracing_with(Some(&home.join("logs")));
    // The platform keyring and persist's sealed seed live under
    // `$CIRIS_DATA_DIR/keyring`, which the HOST's environment sets, not this
    // home. A value left over from another home (an iOS app whose container
    // path changed under a saved `.env`, 2026-12-09; a copied `.env`) points
    // the keyring at a directory this process cannot use, and the node then
    // refuses to start with an at-rest-crypto error that does not name the
    // path. Said here, before compose, so the log names both.
    if let Some(data) = std::env::var_os("CIRIS_DATA_DIR").filter(|d| !d.is_empty()) {
        let data = std::path::PathBuf::from(data);
        let own = home.join("data");
        let stranded = keyring_is_stranded(&own, &data);
        if data_dir_is_outside(&home, &data) || stranded {
            tracing::warn!(
                home = %home.display(),
                ciris_data_dir = %data.display(),
                data_dir_exists = data.is_dir(),
                node_data_dir = %own.display(),
                keyring_left_in_node_data_dir = stranded,
                "CIRIS_DATA_DIR does not name this node's data directory: the store is <home>/data, but the keyring and the sealed seed are read from CIRIS_DATA_DIR/keyring. A value left from another home or another run (a saved .env, a moved app container) makes the node's keys unreachable; when keyring_left_in_node_data_dir is true the sealed files are under <home>/data/keyring and this run will not find them"
            );
        }
    }
    let adapter = crate::py_adapter::build(py, adapter)?;
    let key_id = key_id.unwrap_or_else(|| crate::home_key_id(&home));
    let mut cfg = crate::config::ServerConfig::from_home(home, key_id)
        .map_err(|e| PyRuntimeError::new_err(format!("serve_with_python_adapter: {}", crate::error_chain::render(&e))))?;
    cfg.diagnostics = crate::diag::arm(false);
    let run = move || -> PyResult<()> {
        let label = crate::node_runtime::label();
        let runtime = crate::node_runtime::build(&label)
            .map_err(|e| PyRuntimeError::new_err(format!("ciris-server: runtime: {e}")))?;
        let result = runtime.block_on(crate::serve_with_adapter(cfg, adapter));
        runtime.shutdown_timeout(std::time::Duration::from_secs(5));
        result.map_err(|e| PyRuntimeError::new_err(format!("serve_with_python_adapter: {}", crate::error_chain::render(&e))))
    };
    // The GIL is released while the node runs (the adapter's start/stop take it
    // on their own threads). The node runs on its own OS thread, so a caller
    // that carries a tokio context is not asked to block on a second runtime.
    // A panic is a RuntimeError, never a PanicException the fold's
    // `except Exception` would miss.
    py.detach(move || {
        let guarded = move || {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)).unwrap_or_else(|p| {
                let msg = p
                    .downcast_ref::<&str>()
                    .map(|s| (*s).to_owned())
                    .or_else(|| p.downcast_ref::<String>().cloned())
                    .unwrap_or_else(|| "non-string panic".to_owned());
                Err(PyRuntimeError::new_err(format!("serve_with_python_adapter panicked: {msg}")))
            })
        };
        // Always on its own thread, with a stack this crate sized: the node
        // used to run on the CALLING thread unless that thread carried a tokio
        // context, and the calling thread's stack is the host's (512 KiB for
        // the agent's event loop on iOS; see `crate::sized_thread`).
        std::thread::Builder::new()
            .name("ciris-serve-rt".into())
            .stack_size(crate::sized_thread::SERVE_STACK)
            .spawn(guarded)
            .map_err(|e| PyRuntimeError::new_err(format!("spawn serve thread: {e}")))?
            .join()
            .unwrap_or_else(|_| Err(PyRuntimeError::new_err("ciris-server: serve thread panicked")))
    })
}

/// `shutdown_node(timeout_secs=30.0) -> bool` — stop the node
/// `serve_with_python_adapter` started and wait until it has stopped through
/// its door (listener closed, mesh shut down, serve marker cleared) and its
/// read-API port is bindable again. `True` once stopped (or when nothing was
/// serving), `False` on timeout. Never raises. A host may exit when this
/// returns `True` (CIRISServer#1038: until 0.7.4 it returned at "port free",
/// before the mesh had stopped).
#[pyfunction]
#[pyo3(name = "shutdown_node", signature = (timeout_secs=30.0))]
fn py_shutdown_node(py: Python<'_>, timeout_secs: f64) -> bool {
    let timeout = std::time::Duration::from_secs_f64(timeout_secs.max(0.0));
    py.detach(|| crate::node_control::shutdown_node_blocking(timeout))
}

/// The door to this node's adapters.
fn units_door() -> PyResult<std::sync::Arc<crate::units::NodeDoor>> {
    crate::units::current().ok_or_else(|| PyRuntimeError::new_err("no node is running in this process"))
}

fn as_json(v: &impl serde::Serialize) -> PyResult<String> {
    serde_json::to_string(v).map_err(|e| PyRuntimeError::new_err(e.to_string()))
}

/// Ask the door: `{"<name>": …}` for what was answered, `{"refusal": …}` for a
/// no.
///
/// A fault of the node's own is a no as well. The agent takes an error for "no
/// node is running in this process" and asks the service itself then, which a
/// halt or an owner may have forbidden, or which may have been done already.
fn at_the_door<T, F>(py: Python<'_>, name: &str, asked: F) -> PyResult<String>
where
    T: serde::Serialize + Send,
    F: std::future::Future<Output = Result<T, ciris_units::Refusal>> + Send,
{
    use ciris_units::{reason, Refusal, Whose};
    block(py, async move {
        let said = futures_util::FutureExt::catch_unwind(std::panic::AssertUnwindSafe(asked)).await.unwrap_or_else(|_| {
            tracing::error!(name, "units: the node broke off in the middle of a call");
            Err(Refusal::new(Whose::Unreachable, reason::FAULT, "The node broke off. What it had asked for until then may have been done."))
        });
        match said {
            Ok(v) => as_json(&serde_json::json!({ name: v })),
            Err(refusal) => as_json(&serde_json::json!({ "refusal": refusal })),
        }
    })
}

/// `units() -> str`: the adapters this node runs, as JSON: `{"units": [...]}`,
/// each a `ciris_units::UnitInfo`, or `{"refusal": {...}}`.
#[pyfunction]
fn units(py: Python<'_>) -> PyResult<String> {
    let door = units_door()?;
    at_the_door(py, "units", ciris_units::Door::units(door.as_ref()))
}

/// `unit_ask(ask) -> str`: have the node make one call to a service outside the
/// mesh. `ask` is a `ciris_units::Ask` as JSON: the call, and who wants it made.
/// Answers `{"answer": {...}}` or `{"refusal": {...}}`.
///
/// It returns when the call is over, so never call it on an event loop. To stop
/// waiting does not stop the call: name the time it may take (`patience_ms`).
#[pyfunction]
fn unit_ask(py: Python<'_>, ask: &str) -> PyResult<String> {
    // serde's words for what is wrong can hold what was said.
    let ask = serde_json::from_str(ask).map_err(|e| PyValueError::new_err(format!("no call: line {}, column {}", e.line(), e.column())))?;
    let door = units_door()?;
    at_the_door(py, "answer", ciris_units::Door::ask(door.as_ref(), ask))
}

/// `unit_keep(unit, name, setting, secret=None) -> str`: keep `setting` (JSON) as
/// the setting `name` of the adapter `unit`, and `secret` beside it, sealed for
/// the place the setting names. Left out, a secret that is kept stays. Only the
/// owner decides this: the caller answers for it that they did. Answers
/// `{"kept": null}` or `{"refusal": {...}}`.
#[pyfunction]
#[pyo3(signature = (unit, name, setting, secret=None))]
fn unit_keep(py: Python<'_>, unit: &str, name: &str, setting: &str, secret: Option<String>) -> PyResult<String> {
    let secret = secret.map(ciris_units::Zeroizing::new);
    let setting = serde_json::from_str(setting).map_err(|_| PyValueError::new_err("the setting is no JSON"))?;
    let door = units_door()?;
    at_the_door(py, "kept", ciris_units::Door::keep(door.as_ref(), unit, name, setting, secret))
}

/// `unit_forget(unit, name) -> str`: forget a setting and its secret. As
/// `unit_keep`, the owner's to decide. Answers `{"forgotten": null}` or
/// `{"refusal": {...}}`.
#[pyfunction]
fn unit_forget(py: Python<'_>, unit: &str, name: &str) -> PyResult<String> {
    let door = units_door()?;
    at_the_door(py, "forgotten", ciris_units::Door::forget(door.as_ref(), unit, name))
}

/// `admission_unit_rows(sub, owner_key_id=None) -> str`: the rows that admit the
/// unit of code `sub` (`canonical:sha256:…`), as JSON: a list of what the agent's
/// host decides by (CC 2.7.11). `owner_key_id` is whom the host takes for this
/// device's owner. A row that waits for its receipt is not among them.
#[pyfunction]
#[pyo3(signature = (sub, owner_key_id=None))]
fn admission_unit_rows(py: Python<'_>, sub: String, owner_key_id: Option<String>) -> PyResult<String> {
    let door = units_door()?;
    block(py, async move {
        let rows = crate::units::admitted_rows(door.engine(), &sub, owner_key_id.as_deref()).await;
        as_json(&rows.map_err(|e| PyRuntimeError::new_err(format!("{e:#}")))?)
    })
}

/// The compiled extension, `ciris_server._native` (pyproject `module-name`);
/// `python/ciris_server/__init__.py` re-exports it.
#[pymodule]
fn _native(py: Python<'_>, m: &Bound<'_, PyModule>) -> PyResult<()> {
    // persist's surface, unchanged: `Engine`, its exceptions, its functions.
    register_persist(py, m)?;
    add_persist_submodule(py, m)?;
    // persist's `register` sets `__version__` to persist's; the module says
    // the server's, and names persist's separately.
    m.add("persist_version", m.getattr("__version__")?)?;
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;

    // A live reference to the verify-FFI anchor at init, alongside the
    // `#[used]` static (a linker that ignores `#[used]` keeps it too).
    let _ = std::hint::black_box(ciris_verify_ffi::ciris_verify_ffi_link_anchor());
    // ONE LOG FILE (0.6 rev 20, CIRISServer#912): `init_tracing(
    // python_logging=True)` hands the node's lines to the host's Python
    // `logging` (`crate::py_log_sink`) instead of a file of its own. Registered
    // here, never referenced from the binary (it has no libpython).
    let _ = crate::PYTHON_SINK.set(|| {
        Box::new(crate::py_log_sink::layer::<tracing_subscriber::Registry>()) as crate::ErasedFileLayer
    });
    m.add_function(wrap_pyfunction!(py_init_tracing, m)?)?;
    m.add_function(wrap_pyfunction!(py_main, m)?)?;
    m.add_function(wrap_pyfunction!(py_serve_with_python_adapter, m)?)?;
    m.add_function(wrap_pyfunction!(py_shutdown_node, m)?)?;
    m.add_function(wrap_pyfunction!(sign_object, m)?)?;
    m.add_function(wrap_pyfunction!(verify_object, m)?)?;
    m.add_function(wrap_pyfunction!(enter_background, m)?)?;
    m.add_function(wrap_pyfunction!(enter_foreground, m)?)?;
    m.add_function(wrap_pyfunction!(lifecycle_phase, m)?)?;
    m.add_function(wrap_pyfunction!(calls_joined, m)?)?;
    m.add_function(wrap_pyfunction!(calls_ringing, m)?)?;
    m.add_function(wrap_pyfunction!(resolve_bearer, m)?)?;
    m.add_function(wrap_pyfunction!(egress_scrub, m)?)?;
    m.add_function(wrap_pyfunction!(consent_disclosure, m)?)?;
    m.add_function(wrap_pyfunction!(public_keys, m)?)?;
    m.add_function(wrap_pyfunction!(key_record, m)?)?;
    m.add_function(wrap_pyfunction!(accord_holders, m)?)?;
    m.add_function(wrap_pyfunction!(verify_accord_holder_signature, m)?)?;
    m.add_function(wrap_pyfunction!(node_owner, m)?)?;
    m.add_function(wrap_pyfunction!(owner_standing, m)?)?;
    m.add_function(wrap_pyfunction!(signer_standing, m)?)?;
    m.add_function(wrap_pyfunction!(canonical_servers, m)?)?;
    m.add_function(wrap_pyfunction!(check_build, m)?)?;
    m.add_function(wrap_pyfunction!(rows_about, m)?)?;
    m.add_function(wrap_pyfunction!(audit_canonicalize_for_signing, m)?)?;

    m.add_function(wrap_pyfunction!(signer_key_id, m)?)?;
    m.add_function(wrap_pyfunction!(crate_version, m)?)?;
    m.add_function(wrap_pyfunction!(finish_pending_reset, m)?)?;
    m.add_function(wrap_pyfunction!(start_mesh, m)?)?;
    m.add_function(wrap_pyfunction!(knows_peer, m)?)?;
    m.add_function(wrap_pyfunction!(resolve_peer_kex_pubkeys, m)?)?;
    m.add_function(wrap_pyfunction!(list_peers, m)?)?;
    m.add_function(wrap_pyfunction!(metrics_snapshot, m)?)?;
    m.add_function(wrap_pyfunction!(close, m)?)?;
    // The agent's trace path (FSD/SERVER_0_6_TRACES_LOCAL.md): `LensClient`
    // and the local reads.
    crate::traces::py::register(m)?;
    m.add_function(wrap_pyfunction!(emit_deferral_request, m)?)?;
    m.add_function(wrap_pyfunction!(emit_deferral_response, m)?)?;
    m.add_function(wrap_pyfunction!(emit_identity_amendment, m)?)?;
    m.add_function(wrap_pyfunction!(deferrals_of, m)?)?;
    m.add_function(wrap_pyfunction!(deferral_rows, m)?)?;
    m.add_function(wrap_pyfunction!(end_sessions, m)?)?;
    m.add_function(wrap_pyfunction!(agent_graph_changes, m)?)?;
    m.add_function(wrap_pyfunction!(agent_who_decides, m)?)?;
    m.add_function(wrap_pyfunction!(agent_has_decided, m)?)?;
    m.add_function(wrap_pyfunction!(units, m)?)?;
    m.add_function(wrap_pyfunction!(unit_ask, m)?)?;
    m.add_function(wrap_pyfunction!(unit_keep, m)?)?;
    m.add_function(wrap_pyfunction!(unit_forget, m)?)?;
    m.add_function(wrap_pyfunction!(admission_unit_rows, m)?)?;
    #[cfg(feature = "test-anchor")]
    m.add_function(wrap_pyfunction!(py_test_claim, m)?)?;
    // Whether this build carries the test-only surface (a release wheel: False).
    m.add("_test_anchor", cfg!(feature = "test-anchor"))?;
    Ok(())
}
