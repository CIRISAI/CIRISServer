//! **The 0.5 trace form, verified** (`trace_schema_version` 3.0.0 / 3.1.x,
//! lens-core 1.x): the signature rides ON the trace (`signature` Ed25519,
//! `signature_ml_dsa_65` over `canonical ‖ ed25519_sig`, `pubkey_ml_dsa_65`),
//! over the canonical envelope lens-core's `capture/seal.rs`
//! `build_canonical_envelope` built.
//!
//! persist v62 deleted this verify and its door refuses the form
//! (`earlier_form_object`, CC 2.6.1.12): such a trace is never ADMITTED on 62.
//! A trace exported from a 0.5 node still has to verify, so the reader lives
//! here, pure: the envelope from the wire JSON, the canonicalizer persist's
//! own epoch gate selects for the signed `trace_schema_version` (major ≥ 3:
//! RFC 8785 JCS; 2.x: the Python-compat form), then both halves.

use base64::Engine as _;
use serde_json::{json, Map, Value};

/// lens-core 0.5's `strip_empty` (`capture/seal.rs`, ported unchanged): drop
/// null, `""`, `[]` and `{}` members (recursively; nulls out of arrays). `0`
/// and `false` stay. The 0.6 capture applies it to every component at seal,
/// as 0.5's `build_canonical_envelope` did.
#[must_use]
pub fn strip_empty(value: Value) -> Value {
    fn empty(v: &Value) -> bool {
        match v {
            Value::Null => true,
            Value::String(s) => s.is_empty(),
            Value::Array(a) => a.is_empty(),
            Value::Object(o) => o.is_empty(),
            _ => false,
        }
    }
    match value {
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                let s = strip_empty(v);
                if !empty(&s) {
                    out.insert(k, s);
                }
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(
            arr.into_iter()
                .filter(|v| !v.is_null())
                .map(strip_empty)
                .collect(),
        ),
        other => other,
    }
}

/// The signed envelope of a 0.5 wire trace: the nine envelope members
/// (`task_id` / `completed_at` null when absent) plus `deployment_profile`
/// when present; each component `{agent_id_hash, component_type, data,
/// event_type, timestamp}` through [`strip_empty`], its `agent_id_hash`
/// falling back to the trace's. `data` is taken as on the wire, which already
/// carries `attempt_index`.
///
/// # Errors
/// A trace that is not an object or has no `components` array.
pub fn canonical_envelope(trace: &Value) -> Result<Value, String> {
    let t = trace.as_object().ok_or("a trace is a JSON object")?;
    let agent = t.get("agent_id_hash").cloned().unwrap_or(Value::Null);
    let comps = t
        .get("components")
        .and_then(Value::as_array)
        .ok_or("the trace has no components array")?
        .iter()
        .map(|c| {
            let a = c
                .get("agent_id_hash")
                .filter(|v| v.as_str().is_some_and(|s| !s.is_empty()))
                .cloned()
                .unwrap_or_else(|| agent.clone());
            strip_empty(json!({
                "agent_id_hash": a,
                "component_type": c.get("component_type").cloned().unwrap_or(Value::Null),
                "data": c.get("data").cloned().unwrap_or(Value::Null),
                "event_type": c.get("event_type").cloned().unwrap_or(Value::Null),
                "timestamp": c.get("timestamp").cloned().unwrap_or(Value::Null),
            }))
        })
        .collect::<Vec<_>>();
    let g = |k: &str| t.get(k).cloned().unwrap_or(Value::Null);
    let mut env = Map::new();
    for k in [
        "trace_id",
        "thought_id",
        "task_id",
        "agent_id_hash",
        "started_at",
        "completed_at",
        "trace_level",
        "trace_schema_version",
    ] {
        env.insert(k.into(), g(k));
    }
    env.insert("components".into(), Value::Array(comps));
    if let Some(dp) = t.get("deployment_profile").filter(|v| !v.is_null()) {
        env.insert("deployment_profile".into(), dp.clone());
    }
    Ok(Value::Object(env))
}

/// The bytes a 0.5 trace's signature covers.
///
/// # Errors
/// [`canonical_envelope`]'s; the canonicalizer's.
pub fn canonical_bytes(trace: &Value) -> Result<Vec<u8>, String> {
    use ciris_persist::verify::canonical::canonicalizer_for;
    use ciris_persist::verify::ed25519::canon_version_for_trace_schema;
    let env = canonical_envelope(trace)?;
    let version = trace
        .get("trace_schema_version")
        .and_then(Value::as_str)
        .unwrap_or("2.7.legacy");
    canonicalizer_for(canon_version_for_trace_schema(version))
        .canonicalize_value(&env)
        .map_err(|e| format!("canonicalize: {e}"))
}

fn b64(member: &str, s: &str) -> Result<Vec<u8>, String> {
    use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
    STANDARD
        .decode(s.trim())
        .or_else(|_| URL_SAFE_NO_PAD.decode(s.trim()))
        .or_else(|_| URL_SAFE.decode(s.trim()))
        .map_err(|e| format!("{member} is not base64: {e}"))
}

/// Verify a 0.5 trace's bound hybrid under `ed25519_pub` (the signer's
/// Ed25519 half; the ML-DSA-65 half rides the trace as `pubkey_ml_dsa_65`).
/// `Ok(false)` when either half does not verify.
///
/// # Errors
/// A trace with no signature members, or members that are not base64.
pub fn verify_hybrid(trace: &Value, ed25519_pub: &[u8]) -> Result<bool, String> {
    use ciris_crypto::{ClassicalVerifier as _, PqcVerifier as _};
    let member = |m: &str| {
        trace
            .get(m)
            .and_then(Value::as_str)
            .ok_or_else(|| format!("the trace carries no {m}"))
    };
    let ed_sig = b64("signature", member("signature")?)?;
    let pqc_sig = b64("signature_ml_dsa_65", member("signature_ml_dsa_65")?)?;
    let pqc_pub = b64("pubkey_ml_dsa_65", member("pubkey_ml_dsa_65")?)?;
    let msg = canonical_bytes(trace)?;
    let classical = ciris_crypto::Ed25519Verifier::new()
        .verify(ed25519_pub, &msg, &ed_sig)
        .unwrap_or(false);
    if !classical {
        return Ok(false);
    }
    let mut bound = msg;
    bound.extend_from_slice(&ed_sig);
    Ok(ciris_crypto::MlDsa65Verifier::new()
        .verify(&pqc_pub, &bound, &pqc_sig)
        .unwrap_or(false))
}
